package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

func TestProposalQueueNotificationChecksumIgnoresAgeDrift(t *testing.T) {
	first := map[string]interface{}{
		"environment": "prod",
		"queue_summary": map[string]interface{}{
			"total": 1,
			"oldest_blocked": map[string]interface{}{"proposal_id": "proposal-1", "age_seconds": int64(3600)},
			"oldest_sla_breach": map[string]interface{}{"proposal_id": "proposal-1", "age_seconds": int64(3600)},
		},
		"attention_required": map[string]interface{}{
			"sla_breach_count": 1,
			"oldest_sla_breach": map[string]interface{}{"proposal_id": "proposal-1", "age_seconds": int64(3600)},
		},
		"top_sla_breaches": []map[string]interface{}{
			{"proposal_id": "proposal-1", "sla_age_seconds": int64(3600), "sla_breached": true},
		},
	}
	second := map[string]interface{}{
		"environment": "prod",
		"queue_summary": map[string]interface{}{
			"total": 1,
			"oldest_blocked": map[string]interface{}{"proposal_id": "proposal-1", "age_seconds": int64(3660)},
			"oldest_sla_breach": map[string]interface{}{"proposal_id": "proposal-1", "age_seconds": int64(3660)},
		},
		"attention_required": map[string]interface{}{
			"sla_breach_count": 1,
			"oldest_sla_breach": map[string]interface{}{"proposal_id": "proposal-1", "age_seconds": int64(3660)},
		},
		"top_sla_breaches": []map[string]interface{}{
			{"proposal_id": "proposal-1", "sla_age_seconds": int64(3660), "sla_breached": true},
		},
	}
	if proposalQueueNotificationChecksum(first) != proposalQueueNotificationChecksum(second) {
		t.Fatal("expected age-only changes to preserve the proposal queue notification checksum")
	}

	second["queue_summary"].(map[string]interface{})["total"] = 2
	if proposalQueueNotificationChecksum(first) == proposalQueueNotificationChecksum(second) {
		t.Fatal("expected a substantive queue change to change the proposal queue notification checksum")
	}
}


func TestReconcileProposalQueueDigestNotificationsEmitsSLAResolution(t *testing.T) {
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
					Notifications: config.ProposalQueueNotificationPolicy{
						Enabled:                 true,
						Interval:                "1s",
						MinNotificationInterval: "1s",
						OnlyOnSLABreach:         true,
						Environments:            []string{"prod"},
					},
				},
			},
			NotificationWebhooks: []config.NotificationWebhook{
				{
					URL:    server.URL,
					Events: []string{"proposal.digest", "proposal.sla_resolved"},
				},
			},
		},
	}
	gw, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	now := time.Now().UTC()
	api.updateProposalQueueSLABreachState(proposalQueueDigestNotificationKey("prod"), now.Add(-time.Minute), 1)

	api.reconcileProposalQueueDigestNotifications(now)
	if len(receivedEvents) != 2 {
		t.Fatalf("expected digest and SLA resolution events, got %d (%v)", len(receivedEvents), receivedEvents)
	}
	if !strings.Contains(strings.Join(receivedEvents, ","), "proposal.digest") ||
		!strings.Contains(strings.Join(receivedEvents, ","), "proposal.sla_resolved") {
		t.Fatalf("expected proposal.digest and proposal.sla_resolved events, got %v", receivedEvents)
	}
	if state := api.currentProposalQueueSLABreachState(proposalQueueDigestNotificationKey("prod")); strings.TrimSpace(state.IncidentID) != "" {
		t.Fatalf("expected resolved SLA state to be cleared, got %+v", state)
	}
}
