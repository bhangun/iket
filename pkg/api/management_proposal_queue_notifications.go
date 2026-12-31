package api

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/logging"
)

func (api *ManagementAPI) reconcileProposalQueueDigestNotifications(now time.Time) {
	cfg := api.gateway.GetConfig()
	if cfg == nil || !cfg.Security.MutationPolicy.Enabled {
		return
	}
	policy := cfg.Security.MutationPolicy.ProposalQueue.Notifications
	if !policy.Enabled {
		return
	}

	environments, err := proposalQueueNotificationEnvironments(policy.Environments)
	if err != nil {
		api.logger.Warn("Failed to determine proposal queue notification environments", logging.Error(err))
		return
	}
	interval := proposalQueueDigestNotificationInterval(policy)
	minInterval := proposalQueueDigestNotificationMinInterval(policy)

	for _, environment := range environments {
		key := proposalQueueDigestNotificationKey(environment)
		api.queueDigestNotifyMu.Lock()
		lastSent := api.lastProposalQueueDigestNotificationAt[key]
		lastChecksum := api.lastProposalQueueDigestNotificationChecksum[key]
		api.queueDigestNotifyMu.Unlock()
		if !lastSent.IsZero() && now.Sub(lastSent) < interval {
			continue
		}

		requestURL := "/api/v1/proposals/queue?environment=" + url.QueryEscape(environment)
		req, err := http.NewRequest(http.MethodGet, requestURL, nil)
		if err != nil {
			continue
		}
		snapshot, _, err := api.buildProposalQueueSnapshot(req)
		if err != nil {
			continue
		}
		digest := buildProposalQueueDigestEventData(snapshot)
		digest["environment"] = environment
		checksum := proposalQueueNotificationChecksum(digest)
		attention, _ := digest["attention_required"].(map[string]interface{})
		slaBreachCount := intValue(attention["sla_breach_count"])
		if policy.OnlyOnSLABreach && slaBreachCount == 0 {
			// A transition from an active breach to a healthy queue is still an
			// actionable SLA notification. Allow the event emitter to produce
			// proposal.sla_resolved, but suppress ordinary no-breach digests.
			previousState := api.currentProposalQueueSLABreachState(key)
			if strings.TrimSpace(previousState.IncidentID) == "" {
				continue
			}
		}
		if policy.OnlyOnChange && checksum != "" && checksum == lastChecksum {
			continue
		}
		if !lastSent.IsZero() && now.Sub(lastSent) < minInterval {
			continue
		}

		if api.emitProposalQueueDigestEvents(digest, now, slaBreachCount) > 0 {
			api.queueDigestNotifyMu.Lock()
			api.lastProposalQueueDigestNotificationAt[key] = now
			api.lastProposalQueueDigestNotificationChecksum[key] = checksum
			api.queueDigestNotifyMu.Unlock()
		}
	}
}

func proposalQueueNotificationEnvironments(configured []string) ([]string, error) {
	environments := make(map[string]string, len(configured))
	for _, raw := range configured {
		value := strings.TrimSpace(raw)
		if value != "" {
			environments[strings.ToLower(value)] = value
		}
	}
	if len(environments) == 0 {
		proposals, err := listConfigProposals()
		if err != nil {
			return nil, err
		}
		for _, proposal := range proposals {
			id := strings.TrimSpace(fmt.Sprint(proposal["id"]))
			if id == "" {
				continue
			}
			record, err := loadConfigProposal(id)
			if err != nil {
				continue
			}
			value := strings.TrimSpace(record.Environment)
			if value != "" {
				environments[strings.ToLower(value)] = value
			}
		}
	}
	result := make([]string, 0, len(environments))
	for _, environment := range environments {
		result = append(result, environment)
	}
	sort.Strings(result)
	return result, nil
}

func (api *ManagementAPI) emitProposalQueueDigestEvents(digest map[string]interface{}, now time.Time, slaBreachCount int) int {
	environment := strings.TrimSpace(fmt.Sprint(digest["environment"]))
	payload := managementWebhookEvent{
		Event:       "proposal.digest",
		OccurredAt:  now,
		Environment: environment,
		Data:        digest,
	}
	delivered := api.emitManagementEvent(payload)
	queueKey := proposalQueueDigestNotificationKey(environment)
	slaState, resolvedState, previousState := api.updateProposalQueueSLABreachState(queueKey, now, slaBreachCount)
	if slaBreachCount > 0 {
		slaStateData := buildProposalQueueSLABreachStateData(slaState, now)
		previousTier := ""
		if previousState != nil {
			previousTier = proposalQueueSLABreachTierAt(*previousState, now)
		}
		currentTier := strings.TrimSpace(fmt.Sprint(slaStateData["tier"]))
		if previousTier != currentTier {
			delivered += api.emitManagementEvent(managementWebhookEvent{
				Event:       "proposal.sla_stage_changed",
				OccurredAt:  now,
				Environment: environment,
				Data: map[string]interface{}{
					"queue_summary":        digest["queue_summary"],
					"sla_breach_state":     slaStateData,
					"incident_id":          slaStateData["incident_id"],
					"previous_stage":       previousTier,
					"current_stage":        currentTier,
					"triggered_from_event": "proposal.digest",
				},
			})
		}
		delivered += api.emitManagementEvent(managementWebhookEvent{
			Event:       "proposal.sla_breach",
			OccurredAt:  now,
			Environment: environment,
			Data: map[string]interface{}{
				"queue_summary":      digest["queue_summary"],
				"attention_required": digest["attention_required"],
				"top_sla_breaches":   digest["top_sla_breaches"],
				"sla_breach_state":   slaStateData,
				"sla_breach_tier":    slaStateData["tier"],
				"triggered_from_event": "proposal.digest",
			},
		})
	} else if resolvedState != nil {
		resolvedStateData := buildProposalQueueSLABreachStateData(*resolvedState, now)
		delivered += api.emitManagementEvent(managementWebhookEvent{
			Event:       "proposal.sla_resolved",
			OccurredAt:  now,
			Environment: environment,
			Data: map[string]interface{}{
				"queue_summary":       digest["queue_summary"],
				"resolved_sla_state":  resolvedStateData,
				"incident_id":         resolvedStateData["incident_id"],
				"resolved_from_event": "proposal.digest",
			},
		})
	}
	return delivered
}

func proposalQueueNotificationChecksum(digest map[string]interface{}) string {
	stable := cloneStringInterfaceMap(digest)
	if summary, ok := digest["queue_summary"].(map[string]interface{}); ok {
		stableSummary := cloneStringInterfaceMap(summary)
		for _, key := range []string{"oldest_blocked", "oldest_ready", "oldest_overdue", "oldest_sla_breach"} {
			if value, ok := stableSummary[key].(map[string]interface{}); ok {
				stableValue := cloneStringInterfaceMap(value)
				delete(stableValue, "age_seconds")
				delete(stableValue, "ready_age_seconds")
				stableSummary[key] = stableValue
			}
		}
		stable["queue_summary"] = stableSummary
	}
	if attention, ok := digest["attention_required"].(map[string]interface{}); ok {
		stableAttention := cloneStringInterfaceMap(attention)
		if oldest, ok := attention["oldest_sla_breach"].(map[string]interface{}); ok {
			stableOldest := cloneStringInterfaceMap(oldest)
			delete(stableOldest, "age_seconds")
			stableAttention["oldest_sla_breach"] = stableOldest
		}
		stable["attention_required"] = stableAttention
	}
	if breaches, ok := digest["top_sla_breaches"].([]map[string]interface{}); ok {
		stableBreaches := make([]map[string]interface{}, 0, len(breaches))
		for _, breach := range breaches {
			stableBreach := cloneStringInterfaceMap(breach)
			delete(stableBreach, "sla_age_seconds")
			stableBreaches = append(stableBreaches, stableBreach)
		}
		stable["top_sla_breaches"] = stableBreaches
	}
	return proposalQueueDigestChecksum(stable)
}

func (api *ManagementAPI) autoNotifyProposalQueueDigestNotifications() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		api.reconcileProposalQueueDigestNotifications(time.Now().UTC())
	}
}

