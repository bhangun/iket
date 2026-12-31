package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
	"github.com/bhangun/iket/pkg/config"
	gatewaypkg "github.com/bhangun/iket/pkg/core/gateway"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/gorilla/mux"
)

func TestGetGatewayLimitClassIncidentsReturnsOpenIncidents(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			MutationPolicy: config.MutationPolicy{
				LimitClassAlertNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:  true,
					Window:   "5m",
					MinCount: 3,
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{{URLPattern: "/"}},
				}},
			}},
		}},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "elevated",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               3,
			QueueFullRejections: 3,
		},
	}, base)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-incidents", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassIncidents(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalIncidents int `json:"total_incidents"`
		Incidents      []struct {
			IncidentID         string  `json:"incident_id"`
			Severity           string  `json:"severity"`
			ServiceName        string  `json:"service_name"`
			RoutePath          string  `json:"route_path"`
			LimitType          string  `json:"limit_type"`
			KeyType            string  `json:"key_type"`
			BucketClass        string  `json:"bucket_class"`
			Count              int     `json:"count"`
			IncidentAgeSeconds float64 `json:"incident_age_seconds"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalIncidents != 1 || len(payload.Incidents) != 1 {
		t.Fatalf("expected one open class incident, got %+v", payload)
	}
	incident := payload.Incidents[0]
	if strings.TrimSpace(incident.IncidentID) == "" || incident.Severity != "elevated" || incident.ServiceName != "agent" || incident.RoutePath != "/ai/chat" || incident.LimitType != "concurrency_queue_full" || incident.KeyType != "jwt_sub" || incident.BucketClass != "vip-jwt" || incident.Count != 3 || incident.IncidentAgeSeconds < 0 {
		t.Fatalf("unexpected class incident payload: %+v", incident)
	}
}

func TestGetGatewayLimitClassIncidentsSupportsFilters(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "warning",
			ServiceName:         "search",
			RoutePath:           "/ai/search",
			LimitType:           "rate_limit",
			KeyType:             "api_key",
			BucketClass:         "standard-key",
			Count:               3,
			QueueFullRejections: 0,
		},
	}, base)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-incidents?severity=critical&bucket_class=vip-jwt&limit_type=concurrency_queue_full", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassIncidents(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalIncidents int `json:"total_incidents"`
		Incidents      []struct {
			Severity    string `json:"severity"`
			ServiceName string `json:"service_name"`
			RoutePath   string `json:"route_path"`
			LimitType   string `json:"limit_type"`
			KeyType     string `json:"key_type"`
			BucketClass string `json:"bucket_class"`
		} `json:"incidents"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalIncidents != 1 || len(payload.Incidents) != 1 {
		t.Fatalf("expected exactly one filtered class incident, got %+v", payload)
	}
	incident := payload.Incidents[0]
	if incident.Severity != "critical" || incident.ServiceName != "agent" || incident.RoutePath != "/ai/chat" || incident.LimitType != "concurrency_queue_full" || incident.KeyType != "jwt_sub" || incident.BucketClass != "vip-jwt" {
		t.Fatalf("unexpected filtered class incident payload: %+v", incident)
	}
}

func TestAcknowledgeGatewayLimitClassIncidentUpdatesStateAndEmitsEvent(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event          string
		IncidentID     string
		AcknowledgedBy string
		Note           string
	}
	received := make([]webhookRecord, 0, 2)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:          strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID:     strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			AcknowledgedBy: strings.TrimSpace(fmt.Sprint(data["acknowledged_by"])),
			Note:           strings.TrimSpace(fmt.Sprint(data["acknowledge_note"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_alert_acknowledged"},
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)

	var incidentID string
	api.queueDigestNotifyMu.Lock()
	for _, state := range api.limitClassAlertIncidentState {
		incidentID = strings.TrimSpace(state.IncidentID)
		break
	}
	api.queueDigestNotifyMu.Unlock()
	if incidentID == "" {
		t.Fatalf("expected a created limit class incident id")
	}

	body := strings.NewReader(`{"reviewer":"ops-lead","note":"tracking under incident board"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-incidents/"+incidentID+"/acknowledge", body)
	req = mux.SetURLVars(req, map[string]string{"id": incidentID})
	resp := httptest.NewRecorder()
	api.acknowledgeGatewayLimitClassIncident(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		Success bool `json:"success"`
		Data    struct {
			IncidentID      string `json:"incident_id"`
			Acknowledged    bool   `json:"acknowledged"`
			AcknowledgedBy  string `json:"acknowledged_by"`
			AcknowledgeNote string `json:"acknowledge_note"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if !payload.Success || payload.Data.IncidentID != incidentID || !payload.Data.Acknowledged || payload.Data.AcknowledgedBy != "ops-lead" || payload.Data.AcknowledgeNote != "tracking under incident board" {
		t.Fatalf("unexpected acknowledge response payload: %+v", payload)
	}
	api.queueDigestNotifyMu.Lock()
	found := false
	for _, state := range api.limitClassAlertIncidentState {
		if strings.TrimSpace(state.IncidentID) != incidentID {
			continue
		}
		found = true
		if state.AcknowledgedAt.IsZero() || state.AcknowledgedBy != "ops-lead" || state.AcknowledgeNote != "tracking under incident board" {
			t.Fatalf("unexpected acknowledged state: %+v", state)
		}
	}
	api.queueDigestNotifyMu.Unlock()
	if !found {
		t.Fatalf("expected acknowledged incident to remain open in state")
	}
	if len(received) != 1 || received[0].Event != "gateway.limit_class_alert_acknowledged" || received[0].IncidentID != incidentID || received[0].AcknowledgedBy != "ops-lead" || received[0].Note != "tracking under incident board" {
		t.Fatalf("unexpected acknowledgement webhook payloads: %+v", received)
	}
}

func TestSnoozeGatewayLimitClassIncidentUpdatesStateAndFiltersAlerts(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type webhookRecord struct {
		Event      string
		IncidentID string
		SnoozedBy  string
	}
	received := make([]webhookRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, webhookRecord{
			Event:      strings.TrimSpace(fmt.Sprint(payload["event"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			SnoozedBy:  strings.TrimSpace(fmt.Sprint(data["snoozed_by"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.limit_class_alert_snoozed",
					"gateway.limit_class_alert_digest",
					"gateway.limit_class_alert",
				},
			}},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "agent",
				Host: "http://agent-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/ai/chat",
					Methods: []string{"POST"},
					Backends: []config.Backend{{URLPattern: "/"}},
				}},
			}},
		}},
	}
	gw := newRuntimeManagementTestGateway(t, cfg)
	base := time.Now().UTC()
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	// This test covers incident snooze behavior, not legacy limiter aggregation.
	// Seed the management incident from a typed alert fixture.
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               3,
		QueueFullRejections: 3,
	}}, base)

	var incidentID string
	api.queueDigestNotifyMu.Lock()
	for _, state := range api.limitClassAlertIncidentState {
		incidentID = strings.TrimSpace(state.IncidentID)
		break
	}
	api.queueDigestNotifyMu.Unlock()
	if incidentID == "" {
		t.Fatalf("expected a created limit class incident id")
	}

	body := strings.NewReader(`{"reviewer":"ops-lead","duration":"15m","note":"muting repeated alerts during active mitigation"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-incidents/"+incidentID+"/snooze", body)
	req = mux.SetURLVars(req, map[string]string{"id": incidentID})
	resp := httptest.NewRecorder()
	api.snoozeGatewayLimitClassIncident(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var snoozePayload struct {
		Success bool `json:"success"`
		Data    struct {
			IncidentID string `json:"incident_id"`
			Snoozed    bool   `json:"snoozed"`
			SnoozedBy  string `json:"snoozed_by"`
			SnoozeNote string `json:"snooze_note"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &snoozePayload); err != nil {
		t.Fatalf("failed to decode snooze response: %v", err)
	}
	if !snoozePayload.Success || snoozePayload.Data.IncidentID != incidentID || !snoozePayload.Data.Snoozed || snoozePayload.Data.SnoozedBy != "ops-lead" || snoozePayload.Data.SnoozeNote != "muting repeated alerts during active mitigation" {
		t.Fatalf("unexpected snooze response payload: %+v", snoozePayload)
	}


	if len(received) != 1 {
		t.Fatalf("expected one snooze webhook delivery, got %+v", received)
	}
	if received[0].Event != "gateway.limit_class_alert_snoozed" || received[0].IncidentID != incidentID || received[0].SnoozedBy != "ops-lead" {
		t.Fatalf("unexpected snooze webhook event: %+v", received[0])
	}

	alert := gatewaypkg.RouteLimitClassAlert{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               3,
		QueueFullRejections: 3,
	}
	filtered := api.filterLimitClassAlertSummaryBySnooze(gatewaypkg.RouteLimitClassAlertSummary{
		TotalAlerts: 1,
		Alerts:      []gatewaypkg.RouteLimitClassAlert{alert},
		BySeverity:  map[string]int{"critical": 1},
	}, time.Now().UTC())
	if filtered.TotalAlerts != 0 || len(filtered.Alerts) != 0 {
		t.Fatalf("expected active snooze to filter the matching incident alert, got %+v", filtered)
	}
}

func TestGetGatewayLimitClassSnoozesSupportsExpiringWithinFilter(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "warning",
			ServiceName:         "search",
			RoutePath:           "/ai/search",
			LimitType:           "rate_limit",
			KeyType:             "api_key",
			BucketClass:         "standard-key",
			Count:               3,
			QueueFullRejections: 0,
		},
	}, base)

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		switch strings.TrimSpace(state.BucketClass) {
		case "vip-jwt":
			state.SnoozedUntil = base.Add(10 * time.Minute)
			state.SnoozedBy = "ops-lead"
			state.SnoozeNote = "vip mitigation"
		case "standard-key":
			state.SnoozedUntil = base.Add(45 * time.Minute)
			state.SnoozedBy = "ops-bot"
			state.SnoozeNote = "lower priority monitoring"
		}
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/limit-class-snoozes?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.getGatewayLimitClassSnoozes(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalSnoozes   int    `json:"total_snoozes"`
		ExpiringWithin string `json:"expiring_within"`
		Snoozes        []struct {
			BucketClass            string  `json:"bucket_class"`
			SnoozedBy              string  `json:"snoozed_by"`
			SnoozeNote             string  `json:"snooze_note"`
			RemainingSnoozeSeconds float64 `json:"remaining_snooze_seconds"`
			ExpiringSoon           bool    `json:"expiring_soon"`
		} `json:"snoozes"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalSnoozes != 1 || payload.ExpiringWithin != "15m" || len(payload.Snoozes) != 1 {
		t.Fatalf("expected one expiring-soon snooze, got %+v", payload)
	}
	snooze := payload.Snoozes[0]
	if snooze.BucketClass != "vip-jwt" || snooze.SnoozedBy != "ops-lead" || snooze.SnoozeNote != "vip mitigation" || !snooze.ExpiringSoon || snooze.RemainingSnoozeSeconds <= 0 {
		t.Fatalf("unexpected snooze payload: %+v", snooze)
	}
}

func TestNotifyGatewayLimitClassSnoozesEmitsExpiryEvents(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.limit_class_snooze_expiring_digest",
					"gateway.limit_class_snooze_expiring",
				},
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload struct {
		TotalSnoozes     int `json:"total_snoozes"`
		DigestDeliveries int `json:"digest_deliveries"`
		SnoozeDeliveries int `json:"snooze_deliveries"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.TotalSnoozes != 1 || payload.DigestDeliveries != 1 || payload.SnoozeDeliveries != 1 {
		t.Fatalf("unexpected snooze notify payload: %+v", payload)
	}
	if len(received) != 2 || received[0] != "gateway.limit_class_snooze_expiring_digest" || received[1] != "gateway.limit_class_snooze_expiring" {
		t.Fatalf("expected snooze expiry digest and per-snooze events, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesHonorsWebhookCooldown(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                            server.URL,
				Events:                         []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryCooldown: "30m",
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring" {
		t.Fatalf("expected first snooze expiry delivery, got %v", received)
	}

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on second notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 {
		t.Fatalf("expected webhook cooldown to suppress duplicate snooze expiry delivery, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesHonorsWebhookRemainingThreshold(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                          server.URL,
				Events:                       []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryWithin: "5m",
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 0 {
		t.Fatalf("expected webhook remaining threshold to suppress 10m snooze expiry warning, got %v", received)
	}

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on second notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring" {
		t.Fatalf("expected 4m remaining snooze to satisfy webhook threshold, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesHonorsWebhookSeverityFloor(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(payload["data"].(map[string]interface{})["severity"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                   server.URL,
				Events:                []string{"gateway.limit_class_snooze_expiring"},
				MinLimitAlertSeverity: "critical",
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 0 {
		t.Fatalf("expected critical floor to suppress elevated 10m snooze warning, got %v", received)
	}

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on second notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring:critical" {
		t.Fatalf("expected 4m remaining snooze to emit critical wake-up warning, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesHonorsWebhookStageFilter(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["snooze_stage"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                          server.URL,
				Events:                       []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryStages: []string{"critical"},
			}},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 0 {
		t.Fatalf("expected critical stage filter to suppress elevated 10m snooze warning, got %v", received)
	}

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	resp = httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200 on second notify, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring:critical" {
		t.Fatalf("expected 4m remaining snooze to satisfy critical stage filter, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesUsesConfiguredStageThresholds(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["snooze_stage"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                          server.URL,
				Events:                       []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryStages: []string{"critical"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					SnoozeElevatedWithin: "20m",
					SnoozeCriticalWithin: "12m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring:critical" {
		t.Fatalf("expected configured 12m critical threshold to classify 10m remaining snooze as critical, got %v", received)
	}
}

func TestNotifyGatewayLimitClassSnoozesUsesBucketClassStageThresholds(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["snooze_stage"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:              "jwt_sub",
					BucketRegex:          "^vip-",
					SnoozeElevatedWithin: "20m",
					SnoozeCriticalWithin: "12m",
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                          server.URL,
				Events:                       []string{"gateway.limit_class_snooze_expiring"},
				LimitClassSnoozeExpiryStages: []string{"critical"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					SnoozeElevatedWithin: "15m",
					SnoozeCriticalWithin: "5m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_expiring:critical" {
		t.Fatalf("expected bucket class thresholds to classify 10m remaining snooze as critical, got %v", received)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsAutoEmitsAndHonorsOnlyOnChange(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	receivedEvents := make([]string, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, fmt.Sprint(payload["event"]))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL: server.URL,
				Events: []string{
					"gateway.limit_class_snooze_expiring_digest",
					"gateway.limit_class_snooze_expiring",
				},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					OnlyOnChange:            true,
					Window:                  "15m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(receivedEvents) != 2 {
		t.Fatalf("expected digest plus one snooze expiry event, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.queueDigestNotifyMu.Lock()
	api.lastLimitClassSnoozeNotificationAt = base
	api.queueDigestNotifyMu.Unlock()
	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(30 * time.Second))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected min interval to suppress duplicate snooze expiry notifications, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.queueDigestNotifyMu.Lock()
	api.lastLimitClassSnoozeNotificationAt = base.Add(-2 * time.Minute)
	api.queueDigestNotifyMu.Unlock()
	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(2 * time.Minute))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected unchanged snooze expiry checksum to suppress duplicate notifications, got %d (%v)", len(receivedEvents), receivedEvents)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsEmitsStageChanged(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event       string
		Previous    string
		Current     string
		IncidentID  string
		SnoozeStage string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, receivedEvent{
			Event:       strings.TrimSpace(fmt.Sprint(payload["event"])),
			Previous:    strings.TrimSpace(fmt.Sprint(data["previous_stage"])),
			Current:     strings.TrimSpace(fmt.Sprint(data["current_stage"])),
			IncidentID:  strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			SnoozeStage: strings.TrimSpace(fmt.Sprint(data["snooze_stage"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring", "gateway.limit_class_snooze_stage_changed"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(10 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.limit_class_snooze_expiring" || received[0].SnoozeStage != "elevated" {
		t.Fatalf("expected initial elevated snooze expiry event, got %+v", received)
	}

	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(6 * time.Minute))
	if len(received) != 3 {
		t.Fatalf("expected second expiry plus stage-changed event, got %d (%+v)", len(received), received)
	}
	stageChanged := received[2]
	if stageChanged.Event != "gateway.limit_class_snooze_stage_changed" || stageChanged.Previous != "elevated" || stageChanged.Current != "critical" || stageChanged.SnoozeStage != "critical" || stageChanged.IncidentID == "" {
		t.Fatalf("expected elevated->critical snooze stage change event, got %+v", stageChanged)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsEmitsResumed(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event       string
		Previous    string
		Current     string
		IncidentID  string
		SnoozeStage string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, receivedEvent{
			Event:       strings.TrimSpace(fmt.Sprint(payload["event"])),
			Previous:    strings.TrimSpace(fmt.Sprint(data["previous_stage"])),
			Current:     strings.TrimSpace(fmt.Sprint(data["current_stage"])),
			IncidentID:  strings.TrimSpace(fmt.Sprint(data["incident_id"])),
			SnoozeStage: strings.TrimSpace(fmt.Sprint(data["snooze_stage"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring", "gateway.limit_class_snooze_resumed"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.limit_class_snooze_expiring" || received[0].SnoozeStage != "critical" {
		t.Fatalf("expected initial critical snooze expiry event, got %+v", received)
	}

	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(5 * time.Minute))
	if len(received) != 2 {
		t.Fatalf("expected resumed event after snooze expiry, got %d (%+v)", len(received), received)
	}
	resumed := received[1]
	if resumed.Event != "gateway.limit_class_snooze_resumed" || resumed.Previous != "critical" || resumed.Current != "resumed" || resumed.SnoozeStage != "critical" || resumed.IncidentID == "" {
		t.Fatalf("expected snooze resumed event, got %+v", resumed)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsWebhookEventTypeFilter(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:                        server.URL,
				Events:                     []string{"gateway.limit_class_snooze_expiring", "gateway.limit_class_snooze_resumed"},
				LimitClassSnoozeEventTypes: []string{"resumed"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 0 {
		t.Fatalf("expected resumed-only filter to suppress expiring event, got %v", received)
	}

	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(5 * time.Minute))
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_resumed" {
		t.Fatalf("expected resumed-only filter to deliver only resumed event, got %v", received)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsBucketClassEventPolicy(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	received := make([]string, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:          "jwt_sub",
					BucketRegex:      "^vip-",
					SnoozeEventTypes: []string{"resumed"},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring", "gateway.limit_class_snooze_resumed"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 0 {
		t.Fatalf("expected bucket class resumed-only policy to suppress expiring event, got %v", received)
	}

	api.reconcileGatewayLimitClassSnoozeNotifications(base.Add(5 * time.Minute))
	if len(received) != 1 || received[0] != "gateway.limit_class_snooze_resumed" {
		t.Fatalf("expected bucket class resumed-only policy to emit only resumed event, got %v", received)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsBucketClassDigestExclusion(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event              string
		Count              int
		ExcludedCount      int
		ExcludedByClassLen int
		TopExcludedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if snoozes, ok := data["snoozes"].([]interface{}); ok {
			count = len(snoozes)
		}
		excludedCount := 0
		if value, ok := data["excluded_class_snooze_count"]; ok {
			excludedCount = intValue(value)
		}
		excludedByClassLen := 0
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok {
			excludedByClassLen = len(excluded)
		}
		topExcludedClass := ""
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok && len(excluded) > 0 {
			if entry, ok := excluded[0].(map[string]interface{}); ok {
				topExcludedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
			}
		}
		received = append(received, receivedEvent{
			Event:              strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:              count,
			ExcludedCount:      excludedCount,
			ExcludedByClassLen: excludedByClassLen,
			TopExcludedClass:   topExcludedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:                 "jwt_sub",
					BucketRegex:             "^vip-",
					Priority:                10,
					SnoozeExcludeFromDigest: true,
				},
				"standard-jwt": {
					KeyType:                 "jwt_sub",
					BucketRegex:             "^standard-",
					Priority:                1,
					SnoozeExcludeFromDigest: true,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring_digest", "gateway.limit_class_snooze_expiring"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{{
		Severity:            "critical",
		ServiceName:         "agent",
		RoutePath:           "/ai/chat",
		LimitType:           "concurrency_queue_full",
		KeyType:             "jwt_sub",
		BucketClass:         "vip-jwt",
		Count:               5,
		QueueFullRejections: 5,
	}}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 1 || received[0].Event != "gateway.limit_class_snooze_expiring" {
		t.Fatalf("expected digest exclusion to suppress digest and keep expiring event, got %+v", received)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsDigestExclusionAddsSummaryCounts(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event              string
		Count              int
		ExcludedCount      int
		ExcludedByClassLen int
		TopExcludedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if snoozes, ok := data["snoozes"].([]interface{}); ok {
			count = len(snoozes)
		}
		excludedCount := 0
		if value, ok := data["excluded_class_snooze_count"]; ok {
			excludedCount = intValue(value)
		}
		excludedByClassLen := 0
		topExcludedClass := ""
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok {
			excludedByClassLen = len(excluded)
			if len(excluded) > 0 {
				if entry, ok := excluded[0].(map[string]interface{}); ok {
					topExcludedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
				}
			}
		}
		received = append(received, receivedEvent{
			Event:              strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:              count,
			ExcludedCount:      excludedCount,
			ExcludedByClassLen: excludedByClassLen,
			TopExcludedClass:   topExcludedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:                 "jwt_sub",
					BucketRegex:             "^vip-",
					SnoozeExcludeFromDigest: true,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring_digest", "gateway.limit_class_snooze_expiring"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                 true,
					Interval:                "1m",
					MinNotificationInterval: "1m",
					Window:                  "15m",
					SnoozeElevatedWithin:    "15m",
					SnoozeCriticalWithin:    "5m",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "standard-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search-2",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "standard-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/public",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "public-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 5 {
		t.Fatalf("expected digest plus four expiring events, got %d (%+v)", len(received), received)
	}
	digest := received[0]
	if digest.Event != "gateway.limit_class_snooze_expiring_digest" || digest.Count != 3 || digest.ExcludedCount != 1 || digest.ExcludedByClassLen != 1 || digest.TopExcludedClass != "vip-jwt" {
		t.Fatalf("expected digest to keep three visible snoozes plus one excluded-class summary, got %+v", digest)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsDetailedMinBucketClassPriority(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event              string
		Count              int
		ExcludedCount      int
		ExcludedByClassLen int
		TopExcludedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if snoozes, ok := data["snoozes"].([]interface{}); ok {
			count = len(snoozes)
		}
		excludedCount := 0
		if value, ok := data["excluded_class_snooze_count"]; ok {
			excludedCount = intValue(value)
		}
		excludedByClassLen := 0
		topExcludedClass := ""
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok {
			excludedByClassLen = len(excluded)
			if len(excluded) > 0 {
				if entry, ok := excluded[0].(map[string]interface{}); ok {
					topExcludedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
				}
			}
		}
		received = append(received, receivedEvent{
			Event:              strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:              count,
			ExcludedCount:      excludedCount,
			ExcludedByClassLen: excludedByClassLen,
			TopExcludedClass:   topExcludedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
					Priority:    10,
				},
				"standard-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^standard-",
					Priority:    1,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring_digest", "gateway.limit_class_snooze_expiring"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                        true,
					Interval:                       "1m",
					MinNotificationInterval:        "1m",
					Window:                         "15m",
					SnoozeElevatedWithin:           "15m",
					SnoozeCriticalWithin:           "5m",
					DetailedMinBucketClassPriority: 5,
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "standard-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 3 {
		t.Fatalf("expected digest plus two expiring events, got %d (%+v)", len(received), received)
	}
	digest := received[0]
	if digest.Event != "gateway.limit_class_snooze_expiring_digest" || digest.Count != 1 || digest.ExcludedCount != 1 || digest.ExcludedByClassLen != 1 || digest.TopExcludedClass != "standard-jwt" {
		t.Fatalf("expected digest to keep one detailed snooze and summarize one lower-priority class, got %+v", digest)
	}
}

func TestReconcileGatewayLimitClassSnoozeNotificationsHonorsDetailedMaxBucketClasses(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type receivedEvent struct {
		Event              string
		Count              int
		ExcludedCount      int
		ExcludedByClassLen int
		TopExcludedClass   string
	}
	received := make([]receivedEvent, 0, 8)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		count := 0
		if snoozes, ok := data["snoozes"].([]interface{}); ok {
			count = len(snoozes)
		}
		excludedCount := 0
		if value, ok := data["excluded_class_snooze_count"]; ok {
			excludedCount = intValue(value)
		}
		excludedByClassLen := 0
		topExcludedClass := ""
		if excluded, ok := data["excluded_class_snoozes_by_class"].([]interface{}); ok {
			excludedByClassLen = len(excluded)
			if len(excluded) > 0 {
				if entry, ok := excluded[0].(map[string]interface{}); ok {
					topExcludedClass = strings.TrimSpace(fmt.Sprint(entry["bucket_class"]))
				}
			}
		}
		received = append(received, receivedEvent{
			Event:              strings.TrimSpace(fmt.Sprint(payload["event"])),
			Count:              count,
			ExcludedCount:      excludedCount,
			ExcludedByClassLen: excludedByClassLen,
			TopExcludedClass:   topExcludedClass,
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
					Priority:    10,
				},
				"gold-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^gold-",
					Priority:    7,
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{{
				URL:    server.URL,
				Events: []string{"gateway.limit_class_snooze_expiring_digest", "gateway.limit_class_snooze_expiring"},
			}},
			MutationPolicy: config.MutationPolicy{
				LimitClassSnoozeNotifications: config.PolicyAlertNotificationPolicy{
					Enabled:                        true,
					Interval:                       "1m",
					MinNotificationInterval:        "1m",
					Window:                         "15m",
					SnoozeElevatedWithin:           "15m",
					SnoozeCriticalWithin:           "5m",
					DetailedMinBucketClassPriority: 5,
					DetailedMaxBucketClasses:       1,
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "gold-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	api.reconcileGatewayLimitClassSnoozeNotifications(base)
	if len(received) != 3 {
		t.Fatalf("expected digest plus two expiring events, got %d (%+v)", len(received), received)
	}
	digest := received[0]
	if digest.Event != "gateway.limit_class_snooze_expiring_digest" || digest.Count != 1 || digest.ExcludedCount != 1 || digest.ExcludedByClassLen != 1 || digest.TopExcludedClass != "gold-jwt" {
		t.Fatalf("expected digest quota to keep only the top class snooze detailed and summarize the next class, got %+v", digest)
	}
}

func TestNotifyGatewayLimitClassSnoozesShapesDigestPerWebhookBudget(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type digestView struct {
		Count         int
		ExcludedCount int
	}
	views := make([]digestView, 0, 2)
	serverA := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_snooze_expiring_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if snoozes, ok := data["snoozes"].([]interface{}); ok {
				count = len(snoozes)
			}
			views = append(views, digestView{
				Count:         count,
				ExcludedCount: intValue(data["excluded_class_snooze_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverA.Close()
	serverB := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_snooze_expiring_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if snoozes, ok := data["snoozes"].([]interface{}); ok {
				count = len(snoozes)
			}
			views = append(views, digestView{
				Count:         count,
				ExcludedCount: intValue(data["excluded_class_snooze_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverB.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
			LimitAlertProfiles: map[string]config.LimitAlertRecipientProfile{
				"top-one": {LimitClassDigestMaxBucketClasses: 1},
				"top-two": {LimitClassDigestMaxBucketClasses: 2},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{URL: serverA.URL, Events: []string{"gateway.limit_class_snooze_expiring_digest"}, LimitAlertProfile: "top-one"},
				{URL: serverB.URL, Events: []string{"gateway.limit_class_snooze_expiring_digest"}, LimitAlertProfile: "top-two"},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "gold-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		state.SnoozedUntil = base.Add(4 * time.Minute)
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(views) != 2 {
		t.Fatalf("expected two per-webhook snooze digest views, got %d (%+v)", len(views), views)
	}
	if views[0].Count != 1 || views[0].ExcludedCount != 1 {
		t.Fatalf("expected top-one receiver to get one detailed snooze and one excluded snooze, got %+v", views[0])
	}
	if views[1].Count != 2 || views[1].ExcludedCount != 0 {
		t.Fatalf("expected top-two receiver to get both detailed snoozes, got %+v", views[1])
	}
}

func TestNotifyGatewayLimitClassSnoozesShapesDigestPerWebhookSeverity(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	type digestView struct {
		Count         int
		ExcludedCount int
	}
	views := make([]digestView, 0, 2)
	serverA := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_snooze_expiring_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if snoozes, ok := data["snoozes"].([]interface{}); ok {
				count = len(snoozes)
			}
			views = append(views, digestView{
				Count:         count,
				ExcludedCount: intValue(data["excluded_class_snooze_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverA.Close()
	serverB := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) == "gateway.limit_class_snooze_expiring_digest" {
			data, _ := payload["data"].(map[string]interface{})
			count := 0
			if snoozes, ok := data["snoozes"].([]interface{}); ok {
				count = len(snoozes)
			}
			views = append(views, digestView{
				Count:         count,
				ExcludedCount: intValue(data["excluded_class_snooze_count"]),
			})
		}
		w.WriteHeader(http.StatusOK)
	})
	defer serverB.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt":  {KeyType: "jwt_sub", BucketRegex: "^vip-", Priority: 10},
				"gold-jwt": {KeyType: "jwt_sub", BucketRegex: "^gold-", Priority: 7},
			},
			LimitAlertProfiles: map[string]config.LimitAlertRecipientProfile{
				"critical-only": {LimitClassDigestMinSeverity: "critical"},
				"warning-plus":  {LimitClassDigestMinSeverity: "warning"},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{URL: serverA.URL, Events: []string{"gateway.limit_class_snooze_expiring_digest"}, LimitAlertProfile: "critical-only"},
				{URL: serverB.URL, Events: []string{"gateway.limit_class_snooze_expiring_digest"}, LimitAlertProfile: "warning-plus"},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	base := time.Now().UTC()

	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	api.updateGatewayLimitClassAlertIncidentState([]gatewaypkg.RouteLimitClassAlert{
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/chat",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "vip-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
		{
			Severity:            "critical",
			ServiceName:         "agent",
			RoutePath:           "/ai/search",
			LimitType:           "concurrency_queue_full",
			KeyType:             "jwt_sub",
			BucketClass:         "gold-jwt",
			Count:               5,
			QueueFullRejections: 5,
		},
	}, base)
	api.queueDigestNotifyMu.Lock()
	for key, state := range api.limitClassAlertIncidentState {
		if state.BucketClass == "vip-jwt" {
			state.SnoozedUntil = base.Add(4 * time.Minute)
		} else {
			state.SnoozedUntil = base.Add(10 * time.Minute)
		}
		state.SnoozedBy = "ops-lead"
		api.limitClassAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/limit-class-snoozes/notify?expiring_within=15m", nil)
	resp := httptest.NewRecorder()
	api.notifyGatewayLimitClassSnoozes(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(views) != 2 {
		t.Fatalf("expected two per-webhook severity-shaped snooze digest views, got %d (%+v)", len(views), views)
	}
	if views[0].Count != 1 || views[0].ExcludedCount != 1 {
		t.Fatalf("expected critical-only receiver to keep only the critical snooze detailed, got %+v", views[0])
	}
	if views[1].Count != 2 || views[1].ExcludedCount != 0 {
		t.Fatalf("expected warning-plus receiver to keep both snoozes detailed, got %+v", views[1])
	}
}
