package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/core/gateway"
)

func filterPolicyAlertSummaryBySeverity(summary gateway.PolicyAlertSummary, minSeverity string) gateway.PolicyAlertSummary {
	minRank := slaBreachTierRank(minSeverity)
	if minRank <= 0 {
		return summary
	}
	filtered := gateway.PolicyAlertSummary{
		Window:        summary.Window,
		WindowSeconds: summary.WindowSeconds,
		MinCount:      summary.MinCount,
		BySeverity:    map[string]int{"warning": 0, "elevated": 0, "critical": 0},
	}
	for _, alert := range summary.Alerts {
		if slaBreachTierRank(alert.Severity) < minRank {
			continue
		}
		filtered.Alerts = append(filtered.Alerts, alert)
		filtered.BySeverity[alert.Severity]++
	}
	filtered.TotalAlerts = len(filtered.Alerts)
	return filtered
}

func (api *ManagementAPI) filterPolicyAlertSummaryBySnooze(summary gateway.PolicyAlertSummary, now time.Time) gateway.PolicyAlertSummary {
	filtered := gateway.PolicyAlertSummary{
		Window:        summary.Window,
		WindowSeconds: summary.WindowSeconds,
		MinCount:      summary.MinCount,
		BySeverity:    map[string]int{"warning": 0, "elevated": 0, "critical": 0},
	}

	api.queueDigestNotifyMu.Lock()
	defer api.queueDigestNotifyMu.Unlock()

	for _, alert := range summary.Alerts {
		state, ok := api.policyAlertIncidentState[gatewayPolicyAlertIncidentKey(alert)]
		if ok && !state.SnoozedUntil.IsZero() && state.SnoozedUntil.After(now) {
			continue
		}
		filtered.Alerts = append(filtered.Alerts, alert)
		filtered.BySeverity[alert.Severity]++
	}
	filtered.TotalAlerts = len(filtered.Alerts)
	return filtered
}

func (api *ManagementAPI) filterPolicyIncidentEventsBySnooze(events []managementWebhookEvent, now time.Time) []managementWebhookEvent {
	if len(events) == 0 {
		return events
	}
	filtered := make([]managementWebhookEvent, 0, len(events))
	api.queueDigestNotifyMu.Lock()
	defer api.queueDigestNotifyMu.Unlock()
	for _, event := range events {
		incidentID := strings.TrimSpace(fmt.Sprint(event.Data["incident_id"]))
		suppressed := false
		for _, state := range api.policyAlertIncidentState {
			if strings.TrimSpace(state.IncidentID) != incidentID {
				continue
			}
			if !state.SnoozedUntil.IsZero() && state.SnoozedUntil.After(now) {
				suppressed = true
			}
			break
		}
		if suppressed {
			continue
		}
		filtered = append(filtered, event)
	}
	return filtered
}

func gatewayPolicyAlertIncidentKey(alert gateway.PolicyAlert) string {
	return gatewayPolicyAlertIncidentKeyFromParts(alert.ServiceName, alert.RoutePath, alert.Reason)
}

func gatewayPolicyAlertIncidentStateKey(state gatewayPolicyAlertIncidentState) string {
	return gatewayPolicyAlertIncidentKeyFromParts(state.ServiceName, state.RoutePath, state.Reason)
}

func gatewayPolicyAlertIncidentKeyFromParts(serviceName, routePath, reason string) string {
	return strings.TrimSpace(serviceName) + "|" + strings.TrimSpace(routePath) + "|" + strings.TrimSpace(reason)
}

func shortPolicyAlertIncidentSuffix(key string) string {
	hash := policyAlertIncidentKeyHash(key)
	if len(hash) < 8 {
		return hash
	}
	return hash[:8]
}

func policyAlertIncidentKeyHash(key string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(key)))
	return hex.EncodeToString(sum[:])
}

func buildGatewayPolicyAlertIncidentData(state gatewayPolicyAlertIncidentState, count int, severity string, now time.Time) map[string]interface{} {
	if count <= 0 {
		count = state.LastCount
	}
	if strings.TrimSpace(severity) == "" {
		severity = state.Severity
	}
	age := 0.0
	if !state.FirstSeenAt.IsZero() {
		age = now.Sub(state.FirstSeenAt).Seconds()
		if age < 0 {
			age = 0
		}
	}
	return map[string]interface{}{
		"incident_id":          strings.TrimSpace(state.IncidentID),
		"severity":             strings.TrimSpace(severity),
		"service_name":         strings.TrimSpace(state.ServiceName),
		"route_path":           strings.TrimSpace(state.RoutePath),
		"reason":               strings.TrimSpace(state.Reason),
		"audit":                strings.HasSuffix(strings.ToLower(strings.TrimSpace(state.Reason)), "_audit"),
		"count":                count,
		"first_seen_at":        state.FirstSeenAt,
		"last_seen_at":         state.LastSeenAt,
		"incident_age_seconds": age,
		"assigned":             strings.TrimSpace(state.AssignedTo) != "",
		"assigned_at":          state.AssignedAt,
		"assigned_to":          strings.TrimSpace(state.AssignedTo),
		"assigned_by":          strings.TrimSpace(state.AssignedBy),
		"assignment_note":      strings.TrimSpace(state.AssignmentNote),
		"acknowledged":         !state.AcknowledgedAt.IsZero(),
		"acknowledged_at":      state.AcknowledgedAt,
		"acknowledged_by":      strings.TrimSpace(state.AcknowledgedBy),
		"acknowledge_note":     strings.TrimSpace(state.AcknowledgeNote),
		"snoozed":              !state.SnoozedUntil.IsZero() && state.SnoozedUntil.After(now),
		"snoozed_until":        state.SnoozedUntil,
		"snoozed_by":           strings.TrimSpace(state.SnoozedBy),
		"snooze_note":          strings.TrimSpace(state.SnoozeNote),
	}
}
