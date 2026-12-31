package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/gorilla/mux"
)

func TestApproveProposalEmitsNotificationWebhook(t *testing.T) {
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

	eventCh := make(chan map[string]interface{}, 1)
	headerCh := make(chan http.Header, 1)
	bodyCh := make(chan []byte, 1)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("failed to read webhook body: %v", err)
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(rawBody, &payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		headerCh <- r.Header.Clone()
		bodyCh <- rawBody
		eventCh <- payload
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:             server.URL,
					Events:          []string{"proposal.approved"},
					Timeout:         "2s",
					SigningSecret:   "super-secret",
					SignatureHeader: "X-Test-Signature",
					TimestampHeader: "X-Test-Timestamp",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "notify approval", "CHG-N1", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/approve?reviewer=ops-lead&review_note=Approved", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	w := httptest.NewRecorder()
	api.approveProposal(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	select {
	case payload := <-eventCh:
		headers := <-headerCh
		rawBody := <-bodyCh
		if payload["event"] != "proposal.approved" {
			t.Fatalf("expected proposal.approved event, got %v", payload["event"])
		}
		if payload["proposal_id"] != proposalID {
			t.Fatalf("expected proposal id %s, got %v", proposalID, payload["proposal_id"])
		}
		if payload["reviewer"] != "ops-lead" {
			t.Fatalf("expected reviewer ops-lead, got %v", payload["reviewer"])
		}
		timestamp := headers.Get("X-Test-Timestamp")
		if timestamp == "" {
			t.Fatalf("expected X-Test-Timestamp header to be set")
		}
		expectedSignature := signNotificationWebhook("super-secret", timestamp, rawBody)
		if headers.Get("X-Test-Signature") != expectedSignature {
			t.Fatalf("expected signed webhook header %q, got %q", expectedSignature, headers.Get("X-Test-Signature"))
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for webhook event")
	}
}

func TestApproveProposalEmitsSlackFormattedNotification(t *testing.T) {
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

	bodyCh := make(chan map[string]interface{}, 1)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode slack webhook payload: %v", err)
		}
		bodyCh <- payload
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Format: "slack",
					Events: []string{"proposal.approved"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "notify slack", "CHG-N2", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/approve?reviewer=ops-lead", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	w := httptest.NewRecorder()
	api.approveProposal(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	select {
	case payload := <-bodyCh:
		text, _ := payload["text"].(string)
		if !strings.Contains(text, "proposal.approved") {
			t.Fatalf("expected slack text to contain event, got %q", text)
		}
		if !strings.Contains(text, proposalID) {
			t.Fatalf("expected slack text to contain proposal id, got %q", text)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for slack webhook event")
	}
}

func TestApproveProposalRetriesWebhookAndPersistsDeliveryHistory(t *testing.T) {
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

	requests := 0
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			http.Error(w, "try again", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:         "ops-events",
					URL:          server.URL,
					Events:       []string{"proposal.approved"},
					RetryCount:   1,
					RetryBackoff: "1ms",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "retry delivery", "CHG-N3", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	req := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/approve?reviewer=ops-lead", nil)
	req = mux.SetURLVars(req, map[string]string{"id": proposalID})
	w := httptest.NewRecorder()
	api.approveProposal(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	if requests != 2 {
		t.Fatalf("expected webhook retry to send 2 requests, got %d", requests)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 persisted delivery record, got %d", len(deliveries))
	}
	if deliveries[0]["success"] != true {
		t.Fatalf("expected persisted delivery to be successful, got %v", deliveries[0]["success"])
	}
	if deliveries[0]["attempts"] != float64(2) && deliveries[0]["attempts"] != 2 {
		t.Fatalf("expected persisted delivery attempts to be 2, got %v", deliveries[0]["attempts"])
	}
}

func TestReplayNotificationDeliveryCreatesNewDeliveryRecord(t *testing.T) {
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

	requests := 0
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:   "ops-events",
					URL:    server.URL,
					Events: []string{"proposal.approved"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "staging", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "rollout", "replay delivery", "CHG-N4", time.Time{}, 1, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save proposal: %v", err)
	}

	approveReq := httptest.NewRequest("POST", "/api/v1/proposals/"+proposalID+"/approve?reviewer=ops-lead", nil)
	approveReq = mux.SetURLVars(approveReq, map[string]string{"id": proposalID})
	approveResp := httptest.NewRecorder()
	api.approveProposal(approveResp, approveReq)
	if approveResp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", approveResp.Code, approveResp.Body.String())
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 delivery before replay, got %d", len(deliveries))
	}
	sourceID, _ := deliveries[0]["id"].(string)
	if sourceID == "" {
		t.Fatalf("expected delivery id in persisted record")
	}

	replayReq := httptest.NewRequest("POST", "/api/v1/notifications/deliveries/"+sourceID+"/replay", nil)
	replayReq = mux.SetURLVars(replayReq, map[string]string{"id": sourceID})
	replayResp := httptest.NewRecorder()
	api.replayNotificationDelivery(replayResp, replayReq)
	if replayResp.Code != http.StatusOK {
		t.Fatalf("expected 200 from replay, got %d: %s", replayResp.Code, replayResp.Body.String())
	}

	if requests != 2 {
		t.Fatalf("expected webhook server to receive 2 requests after replay, got %d", requests)
	}

	deliveries, err = listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries after replay: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("expected 2 deliveries after replay, got %d", len(deliveries))
	}
	foundReplay := false
	for _, delivery := range deliveries {
		if delivery["replay_of"] == sourceID {
			foundReplay = true
			break
		}
	}
	if !foundReplay {
		t.Fatalf("expected replay delivery linked back to source %s", sourceID)
	}
}

func TestListNotificationDeliveriesAppliesFilters(t *testing.T) {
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

	err = saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:            "ntf-a",
		Event:         "proposal.approved",
		ProposalID:    "prp-1",
		WebhookName:   "ops-events",
		WebhookURL:    "https://ops.example.com/a",
		WebhookFormat: "slack",
		OccurredAt:    time.Now().UTC(),
		DeliveredAt:   time.Now().UTC(),
		Success:       true,
		Attempts:      1,
	})
	if err != nil {
		t.Fatalf("failed to save first delivery record: %v", err)
	}
	err = saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:            "ntf-b",
		Event:         "proposal.canary_aborted",
		ProposalID:    "prp-2",
		WebhookName:   "pager",
		WebhookURL:    "https://ops.example.com/b",
		WebhookFormat: "generic",
		OccurredAt:    time.Now().UTC(),
		DeliveredAt:   time.Now().UTC(),
		Success:       false,
		Attempts:      2,
		LastError:     "webhook responded with status 500",
	})
	if err != nil {
		t.Fatalf("failed to save second delivery record: %v", err)
	}

	api := NewManagementAPI(mustTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}}), logging.NewLogger(false), nil)
	req := httptest.NewRequest("GET", "/api/v1/notifications/deliveries?event=proposal.canary_aborted&success=false&webhook=pager", nil)
	resp := httptest.NewRecorder()
	api.listNotificationDeliveries(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}

	var payload map[string]interface{}
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	deliveries, ok := payload["deliveries"].([]interface{})
	if !ok {
		t.Fatalf("expected deliveries array, got %T", payload["deliveries"])
	}
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 filtered delivery, got %d", len(deliveries))
	}
	item := deliveries[0].(map[string]interface{})
	if item["id"] != "ntf-b" {
		t.Fatalf("expected filtered delivery ntf-b, got %v", item["id"])
	}
}

func TestReplayFailedNotificationDeliveriesReplaysMatchingFailures(t *testing.T) {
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

	requests := 0
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusNoContent)
	})
	defer server.Close()

	payload := managementWebhookEvent{
		Event:      "proposal.canary_aborted",
		OccurredAt: time.Now().UTC(),
		ProposalID: "prp-2",
	}
	webhook := config.NotificationWebhook{
		Name:   "pager",
		URL:    server.URL,
		Events: []string{"proposal.canary_aborted"},
	}
	err = saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:            "ntf-failed",
		Event:         payload.Event,
		ProposalID:    payload.ProposalID,
		WebhookName:   webhook.Name,
		WebhookURL:    webhook.URL,
		WebhookFormat: webhook.Format,
		OccurredAt:    payload.OccurredAt,
		DeliveredAt:   time.Now().UTC(),
		Success:       false,
		Attempts:      1,
		LastError:     "webhook responded with status 500",
		Webhook:       webhook,
		Payload:       payload,
	})
	if err != nil {
		t.Fatalf("failed to save failed delivery record: %v", err)
	}
	err = saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:            "ntf-success",
		Event:         "proposal.approved",
		ProposalID:    "prp-1",
		WebhookName:   "ops-events",
		WebhookURL:    "https://ops.example.com/a",
		WebhookFormat: "slack",
		OccurredAt:    time.Now().UTC(),
		DeliveredAt:   time.Now().UTC(),
		Success:       true,
		Attempts:      1,
	})
	if err != nil {
		t.Fatalf("failed to save success delivery record: %v", err)
	}

	api := NewManagementAPI(mustTestGateway(t, &config.Config{Server: config.ServerConfig{Port: 8080}}), logging.NewLogger(false), nil)
	req := httptest.NewRequest("POST", "/api/v1/notifications/deliveries/replay-failed?event=proposal.canary_aborted&webhook=pager", nil)
	resp := httptest.NewRecorder()
	api.replayFailedNotificationDeliveries(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if requests != 1 {
		t.Fatalf("expected 1 replayed webhook request, got %d", requests)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list deliveries after bulk replay: %v", err)
	}
	if len(deliveries) != 3 {
		t.Fatalf("expected 3 delivery records after replay, got %d", len(deliveries))
	}
}

func TestNotifyProposalQueueDigestEmitsDigestAndSLABreachEvents(t *testing.T) {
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

	receivedEvents := make([]string, 0, 2)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		receivedEvents = append(receivedEvents, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"proposal.digest", "proposal.sla_breach"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N1", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?status=pending&urgency=overdue", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(receivedEvents) != 2 {
		t.Fatalf("expected 2 notification events, got %d (%v)", len(receivedEvents), receivedEvents)
	}
	if !strings.Contains(strings.Join(receivedEvents, ","), "proposal.digest") || !strings.Contains(strings.Join(receivedEvents, ","), "proposal.sla_breach") {
		t.Fatalf("expected proposal.digest and proposal.sla_breach events, got %v", receivedEvents)
	}

	deliveries, err := listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries: %v", err)
	}
	if len(deliveries) != 2 {
		t.Fatalf("expected 2 persisted delivery records, got %d", len(deliveries))
	}
}

func TestReconcileProposalQueueDigestNotificationsDebouncesUnchangedDigests(t *testing.T) {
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
		receivedEvents = append(receivedEvents, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					Notifications: config.ProposalQueueNotificationPolicy{
						Enabled:                 true,
						Interval:                "1m",
						MinNotificationInterval: "30s",
						OnlyOnChange:            true,
						Environments:            []string{"prod"},
					},
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"proposal.digest", "proposal.sla_breach"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N2", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	now := time.Now().UTC()
	api.reconcileProposalQueueDigestNotifications(now)
	if len(receivedEvents) != 2 {
		t.Fatalf("expected first reconcile to emit 2 events, got %d (%v)", len(receivedEvents), receivedEvents)
	}

	api.reconcileProposalQueueDigestNotifications(now.Add(2 * time.Minute))
	if len(receivedEvents) != 2 {
		t.Fatalf("expected unchanged digest to be suppressed, got %d events (%v)", len(receivedEvents), receivedEvents)
	}

	secondID, err := saveConfigProposal("config_merge", "merge", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked second", "CHG-N3", time.Now().UTC().Add(time.Hour), 1, map[string]interface{}{"action": "merge"}, cfg)
	if err != nil {
		t.Fatalf("failed to save second blocked proposal: %v", err)
	}
	secondRecord, err := loadConfigProposal(secondID)
	if err != nil {
		t.Fatalf("failed to load second blocked proposal: %v", err)
	}
	secondRecord.CreatedAt = time.Now().UTC().Add(-3 * time.Hour)
	if err := saveConfigProposalRecord(secondRecord); err != nil {
		t.Fatalf("failed to persist second blocked proposal: %v", err)
	}

	api.reconcileProposalQueueDigestNotifications(now.Add(4 * time.Minute))
	if len(receivedEvents) != 4 {
		t.Fatalf("expected changed digest to emit another 2 events, got %d (%v)", len(receivedEvents), receivedEvents)
	}
}

func TestNotifyProposalQueueDigestHonorsWebhookSLABreachThresholds(t *testing.T) {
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

	received := make([]string, 0, 3)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode webhook payload: %v", err)
		}
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(r.Header.Get("X-Iket-Event")))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:   "digest-all",
					URL:    server.URL,
					Events: []string{"proposal.digest", "proposal.sla_breach"},
				},
				{
					Name:              "sla-high-threshold",
					URL:               server.URL,
					Events:            []string{"proposal.sla_breach"},
					MinSLABreachCount: 2,
					Environments:      []string{"prod"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N4", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	digestCount := 0
	slaCount := 0
	for _, event := range received {
		if strings.Contains(event, "proposal.digest") {
			digestCount++
		}
		if strings.Contains(event, "proposal.sla_breach") {
			slaCount++
		}
	}
	if digestCount != 1 {
		t.Fatalf("expected exactly one digest delivery, got %d (%v)", digestCount, received)
	}
	if slaCount != 1 {
		t.Fatalf("expected only the low-threshold webhook to receive proposal.sla_breach, got %d (%v)", slaCount, received)
	}
}

func TestNotifyProposalQueueDigestHonorsWebhookSustainedSLABreachThresholds(t *testing.T) {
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

	generalReceived := make([]string, 0, 4)
	escalationReceived := make([]string, 0, 2)
	generalServer := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode general webhook payload: %v", err)
		}
		generalReceived = append(generalReceived, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer generalServer.Close()
	escalationServer := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode escalation webhook payload: %v", err)
		}
		escalationReceived = append(escalationReceived, strings.TrimSpace(fmt.Sprint(payload["event"])))
		w.WriteHeader(http.StatusOK)
	})
	defer escalationServer.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:   "digest-all",
					URL:    generalServer.URL,
					Events: []string{"proposal.digest", "proposal.sla_breach"},
				},
				{
					Name:                      "sla-sustained",
					URL:                       escalationServer.URL,
					Events:                    []string{"proposal.sla_breach"},
					Environments:              []string{"prod"},
					MinConsecutiveSLABreaches: 2,
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N5", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected first notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(escalationReceived) != 0 {
		t.Fatalf("expected sustained escalation webhook to stay quiet on first breach, got %v", escalationReceived)
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected second notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	generalSLACount := 0
	for _, event := range generalReceived {
		if event == "proposal.sla_breach" {
			generalSLACount++
		}
	}
	if generalSLACount != 2 {
		t.Fatalf("expected general webhook to receive two proposal.sla_breach events, got %d (%v)", generalSLACount, generalReceived)
	}
	if len(escalationReceived) != 1 || escalationReceived[0] != "proposal.sla_breach" {
		t.Fatalf("expected sustained escalation webhook to receive exactly one proposal.sla_breach after the second breach, got %v", escalationReceived)
	}
}

func TestNotifyProposalQueueDigestHonorsWebhookSLABreachTierThresholds(t *testing.T) {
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

	elevatedReceived := make([]string, 0, 2)
	criticalReceived := make([]string, 0, 2)
	elevatedServer := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode elevated webhook payload: %v", err)
		}
		elevatedReceived = append(elevatedReceived, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(payload["data"].(map[string]interface{})["sla_breach_tier"])))
		w.WriteHeader(http.StatusOK)
	})
	defer elevatedServer.Close()
	criticalServer := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode critical webhook payload: %v", err)
		}
		criticalReceived = append(criticalReceived, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(payload["data"].(map[string]interface{})["sla_breach_tier"])))
		w.WriteHeader(http.StatusOK)
	})
	defer criticalServer.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:             "sla-elevated",
					URL:              elevatedServer.URL,
					Events:           []string{"proposal.sla_breach"},
					Environments:     []string{"prod"},
					MinSLABreachTier: "elevated",
				},
				{
					Name:             "sla-critical",
					URL:              criticalServer.URL,
					Events:           []string{"proposal.sla_breach"},
					Environments:     []string{"prod"},
					MinSLABreachTier: "critical",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N6", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected first notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(elevatedReceived) != 0 || len(criticalReceived) != 0 {
		t.Fatalf("expected no tiered escalation on first warning breach, got elevated=%v critical=%v", elevatedReceived, criticalReceived)
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected second notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(elevatedReceived) != 1 || elevatedReceived[0] != "proposal.sla_breach:elevated" {
		t.Fatalf("expected elevated webhook to receive one elevated event after second breach, got %v", elevatedReceived)
	}
	if len(criticalReceived) != 0 {
		t.Fatalf("expected critical webhook to stay quiet after elevated-only breach, got %v", criticalReceived)
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected third notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}
	if len(criticalReceived) != 1 || criticalReceived[0] != "proposal.sla_breach:critical" {
		t.Fatalf("expected critical webhook to receive one critical event after third breach, got %v", criticalReceived)
	}
}

func TestNotifyProposalQueueDigestHonorsWebhookSLABreachCooldownWithTierBypass(t *testing.T) {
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
			t.Fatalf("failed to decode cooldown webhook payload: %v", err)
		}
		data, _ := payload["data"].(map[string]interface{})
		received = append(received, strings.TrimSpace(fmt.Sprint(payload["event"]))+":"+strings.TrimSpace(fmt.Sprint(data["sla_breach_tier"])))
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:              "sla-cooldown",
					URL:               server.URL,
					Events:            []string{"proposal.sla_breach"},
					Environments:      []string{"prod"},
					MinSLABreachTier:  "warning",
					SLABreachCooldown: "1h",
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N7", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	for i := 0; i < 4; i++ {
		resp := httptest.NewRecorder()
		api.notifyProposalQueueDigest(resp, req)
		if resp.Code != http.StatusOK {
			t.Fatalf("expected notify %d to return 200, got %d: %s", i+1, resp.Code, resp.Body.String())
		}
	}

	expected := []string{
		"proposal.sla_breach:warning",
		"proposal.sla_breach:elevated",
		"proposal.sla_breach:critical",
	}
	if !reflect.DeepEqual(received, expected) {
		t.Fatalf("expected cooldown webhook to suppress repeated same-tier critical alert while allowing tier rises, got %v want %v", received, expected)
	}
}

func TestNotifyProposalQueueDigestEmitsSLAResolvedForSameIncident(t *testing.T) {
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
	}
	received := make([]webhookRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode lifecycle webhook payload: %v", err)
		}
		event := strings.TrimSpace(fmt.Sprint(payload["event"]))
		data, _ := payload["data"].(map[string]interface{})
		incidentID := ""
		if event == "proposal.sla_breach" {
			if state, ok := data["sla_breach_state"].(map[string]interface{}); ok {
				incidentID = strings.TrimSpace(fmt.Sprint(state["incident_id"]))
			}
		}
		if event == "proposal.sla_resolved" {
			incidentID = strings.TrimSpace(fmt.Sprint(data["incident_id"]))
		}
		received = append(received, webhookRecord{Event: event, IncidentID: incidentID})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:         "lifecycle",
					URL:          server.URL,
					Events:       []string{"proposal.sla_breach", "proposal.sla_resolved"},
					Environments: []string{"prod"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N8", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected breach notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	record, err = loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC()
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist resolved proposal: %v", err)
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected resolved notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	breachIncident := ""
	resolvedIncident := ""
	for _, item := range received {
		if item.Event == "proposal.sla_breach" && breachIncident == "" {
			breachIncident = item.IncidentID
		}
		if item.Event == "proposal.sla_resolved" && resolvedIncident == "" {
			resolvedIncident = item.IncidentID
		}
	}
	if strings.TrimSpace(breachIncident) == "" {
		t.Fatalf("expected proposal.sla_breach with incident id, got %v", received)
	}
	if strings.TrimSpace(resolvedIncident) == "" {
		t.Fatalf("expected proposal.sla_resolved with incident id, got %v", received)
	}
	if breachIncident != resolvedIncident {
		t.Fatalf("expected resolved incident id to match breach incident id, got breach=%q resolved=%q", breachIncident, resolvedIncident)
	}
}

func TestNotifyProposalQueueDigestEmitsSLAStageChangedProgression(t *testing.T) {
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

	type stageRecord struct {
		Previous   string
		Current    string
		IncidentID string
	}
	stages := make([]stageRecord, 0, 4)
	server := newNotificationTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		var payload map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatalf("failed to decode stage webhook payload: %v", err)
		}
		if strings.TrimSpace(fmt.Sprint(payload["event"])) != "proposal.sla_stage_changed" {
			w.WriteHeader(http.StatusOK)
			return
		}
		data, _ := payload["data"].(map[string]interface{})
		stages = append(stages, stageRecord{
			Previous:   strings.TrimSpace(fmt.Sprint(data["previous_stage"])),
			Current:    strings.TrimSpace(fmt.Sprint(data["current_stage"])),
			IncidentID: strings.TrimSpace(fmt.Sprint(data["incident_id"])),
		})
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			MutationPolicy: config.MutationPolicy{
				Enabled: true,
				ProposalQueue: config.ProposalQueuePolicy{
					EnvironmentUrgency: map[string]config.ProposalQueueUrgencyThresholds{
						"prod": {
							BlockedAgingAfter:   "30m",
							BlockedOverdueAfter: "1h",
						},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					Name:         "stage-events",
					URL:          server.URL,
					Events:       []string{"proposal.sla_stage_changed"},
					Environments: []string{"prod"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	proposalID, err := saveConfigProposal("services_replace", "replace", "deploy-bot", "prod", "", "", nil, nil, nil, 0, nil, 0, 0, "", false, "", "", "blocked", "queue blocked", "CHG-N9", time.Now().UTC().Add(time.Hour), 2, map[string]interface{}{"action": "replace"}, cfg)
	if err != nil {
		t.Fatalf("failed to save blocked proposal: %v", err)
	}
	record, err := loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load blocked proposal: %v", err)
	}
	record.CreatedAt = time.Now().UTC().Add(-2 * time.Hour)
	if err := saveConfigProposalRecord(record); err != nil {
		t.Fatalf("failed to persist blocked proposal: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/proposals/queue/notify-digest?environment=prod", nil)
	resp := httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected first stage notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	resp = httptest.NewRecorder()
	api.notifyProposalQueueDigest(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("expected second stage notify to return 200, got %d: %s", resp.Code, resp.Body.String())
	}

	if len(stages) != 2 {
		t.Fatalf("expected two stage change events, got %d (%v)", len(stages), stages)
	}
	if stages[0].Previous != "" || stages[0].Current != "warning" {
		t.Fatalf("expected first stage change to open warning incident, got %+v", stages[0])
	}
	if stages[1].Previous != "warning" || stages[1].Current != "elevated" {
		t.Fatalf("expected second stage change to elevate warning -> elevated, got %+v", stages[1])
	}
	if strings.TrimSpace(stages[0].IncidentID) == "" || stages[0].IncidentID != stages[1].IncidentID {
		t.Fatalf("expected both stage changes to share one incident id, got %+v", stages)
	}
}
