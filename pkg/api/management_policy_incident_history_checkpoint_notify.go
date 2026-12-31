package api

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/logging"
)

const gatewayPolicyIncidentHistoryCheckpointAttentionDigestTopLimit = 5

func (api *ManagementAPI) notifyGatewayPolicyIncidentHistoryCheckpointAttention(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	dryRun := parseBoolQuery(r, "dry_run", false)
	options, err := parseGatewayPolicyIncidentHistoryCheckpointListOptions(r)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid policy incident history checkpoint notification query", err), http.StatusBadRequest)
		return
	}
	options.AttentionOnly = true

	records, totalCheckpoints, err := api.listGatewayPolicyIncidentHistoryCheckpointViews(options, now)
	if err != nil {
		api.writeManagedError(w, managedError("policy_incident_history_checkpoint_attention_unavailable", "Failed to load policy incident history checkpoints for notification", err), http.StatusInternalServerError)
		return
	}

	summary := buildGatewayPolicyIncidentHistoryCheckpointHealthSummary(records, totalCheckpoints)
	topLimit := parsePositiveIntQuery(r, "top", gatewayPolicyIncidentHistoryCheckpointAttentionDigestTopLimit)
	data := gatewayPolicyIncidentHistoryCheckpointAttentionDigestData(options, records, totalCheckpoints, summary, topLimit, api.policyIncidentHistoryConfigured(), api.policyIncidentHistoryCheckpointConfigured(), now)
	maxCheckpointEvents := parsePositiveIntQuery(r, "max_checkpoints", 0)
	checkpointEvents := gatewayPolicyIncidentHistoryCheckpointAttentionEventCheckpoints(records, maxCheckpointEvents)
	notifyState := api.gatewayPolicyIncidentHistoryCheckpointAttentionNotificationState(r, options, records, maxCheckpointEvents, topLimit, now)
	shouldNotify := len(records) > 0 && !notifyState.Suppressed

	digestDeliveries := 0
	checkpointDeliveries := 0
	attentionStatePersisted := false
	if shouldNotify && !dryRun {
		digestDeliveries = api.emitManagementEvent(managementWebhookEvent{
			Event:      "gateway.policy_incident_history_checkpoint_attention_digest",
			OccurredAt: now,
			Data:       data,
		})
		for _, checkpoint := range checkpointEvents {
			checkpointDeliveries += api.emitManagementEvent(managementWebhookEvent{
				Event:      "gateway.policy_incident_history_checkpoint_attention",
				OccurredAt: now,
				Data:       gatewayPolicyIncidentHistoryCheckpointAttentionEventData(checkpoint, options),
			})
		}
		attentionStatePersisted = api.recordGatewayPolicyIncidentHistoryCheckpointAttentionNotificationState(notifyState.Key, notifyState.Checksum, now)
	}

	wouldDigestEventCount := 0
	wouldCheckpointEventCount := 0
	if shouldNotify {
		wouldDigestEventCount = 1
		wouldCheckpointEventCount = len(checkpointEvents)
	}

	response := make(map[string]interface{}, len(data)+18)
	for key, value := range data {
		response[key] = value
	}
	response["dry_run"] = dryRun
	response["digest_deliveries"] = digestDeliveries
	response["checkpoint_deliveries"] = checkpointDeliveries
	response["would_digest_event_count"] = wouldDigestEventCount
	response["would_checkpoint_event_count"] = wouldCheckpointEventCount
	response["max_checkpoints"] = maxCheckpointEvents
	response["notified_checkpoint_count"] = len(checkpointEvents)
	response["skipped_checkpoint_count"] = len(records) - len(checkpointEvents)
	response["checkpoint_events_truncated"] = len(checkpointEvents) < len(records)
	response["attention_notified"] = shouldNotify && !dryRun
	response["attention_would_notify"] = shouldNotify
	response["attention_state_persisted"] = attentionStatePersisted
	response["attention_checksum"] = notifyState.Checksum
	response["attention_notification_key"] = notifyState.Key
	response["only_on_change"] = notifyState.OnlyOnChange
	response["min_interval"] = notifyState.MinIntervalSource
	response["min_interval_seconds"] = int(notifyState.MinInterval.Seconds())
	response["force"] = notifyState.Force
	response["suppressed"] = notifyState.Suppressed
	response["suppressed_reason"] = notifyState.SuppressedReason
	if !notifyState.LastNotifiedAt.IsZero() {
		response["last_notified_at"] = notifyState.LastNotifiedAt
	}
	if !notifyState.NextNotifyAfter.IsZero() {
		response["next_notify_after"] = notifyState.NextNotifyAfter
	}
	api.writeJSON(w, response)
}

func gatewayPolicyIncidentHistoryCheckpointAttentionDigestData(options gatewayPolicyIncidentHistoryCheckpointListOptions, records []gatewayPolicyIncidentHistoryCheckpointView, totalCheckpoints int, summary gatewayPolicyIncidentHistoryCheckpointHealthSummary, topLimit int, historyConfigured bool, checkpointConfigured bool, generatedAt time.Time) map[string]interface{} {
	return map[string]interface{}{
		"checkpoint":                     options.Consumer,
		"owner":                          options.Owner,
		"purpose":                        options.Purpose,
		"escalation_team":                options.EscalationTeam,
		"service_tier":                   options.ServiceTier,
		"lease_owner":                    options.LeaseOwner,
		"status":                         options.Status,
		"pending_only":                   options.PendingOnly,
		"attention_only":                 true,
		"leased_only":                    options.LeasedOnly,
		"active_lease_only":              options.ActiveLeaseOnly,
		"missing_lease_only":             options.MissingLeaseOnly,
		"expired_lease_only":             options.ExpiredLeaseOnly,
		"lease_renew_within":             options.LeaseRenewWithinSource,
		"lease_renewal_recommended_only": options.LeaseRenewalRecommendedOnly,
		"min_alert_severity":             options.MinAlertSeverity,
		"alert_policy":                   options.AlertPolicy,
		"alert_policy_reason":            options.AlertPolicyReason,
		"attention_reason":               options.AttentionReason,
		"min_pending":                    options.MinPending,
		"lag_after":                      options.LagAfterSource,
		"heartbeat_after":                options.HeartbeatAfterSource,
		"history_store_configured":       historyConfigured,
		"checkpoint_store_configured":    checkpointConfigured,
		"total_checkpoints":              totalCheckpoints,
		"matched_checkpoints":            len(records),
		"attention_checkpoint_count":     len(records),
		"top":                            topLimit,
		"summary":                        summary,
		"top_alert_policy_checkpoints":   gatewayPolicyIncidentHistoryCheckpointTopAlertPolicyRows(records, topLimit),
		"top_attention_checkpoints":      gatewayPolicyIncidentHistoryCheckpointTopAttentionRows(records, topLimit),
		"top_lease_missing_checkpoints":  gatewayPolicyIncidentHistoryCheckpointTopLeaseMissingRows(records, topLimit),
		"top_lease_renewal_checkpoints":  gatewayPolicyIncidentHistoryCheckpointTopLeaseRenewalRows(records, topLimit),
		"top_pending_checkpoints":        gatewayPolicyIncidentHistoryCheckpointTopPendingRows(records, topLimit),
		"top_lagging_checkpoints":        gatewayPolicyIncidentHistoryCheckpointTopLaggingRows(records, topLimit),
		"top_heartbeat_checkpoints":      gatewayPolicyIncidentHistoryCheckpointTopHeartbeatRows(records, topLimit),
		"checkpoints":                    gatewayPolicyIncidentHistoryCheckpointAttentionRows(records),
		"generated_at":                   generatedAt,
	}
}

func gatewayPolicyIncidentHistoryCheckpointAttentionRows(records []gatewayPolicyIncidentHistoryCheckpointView) []map[string]interface{} {
	rows := make([]map[string]interface{}, 0, len(records))
	for _, record := range records {
		rows = append(rows, gatewayPolicyIncidentHistoryCheckpointAttentionRow(record))
	}
	return rows
}

func gatewayPolicyIncidentHistoryCheckpointAttentionRow(record gatewayPolicyIncidentHistoryCheckpointView) map[string]interface{} {
	row := map[string]interface{}{
		"version":                   record.Version,
		"consumer":                  record.Consumer,
		"consumer_hash":             record.ConsumerHash,
		"event_id":                  record.EventID,
		"updated_at":                record.UpdatedAt,
		"owner":                     record.Owner,
		"purpose":                   record.Purpose,
		"last_seen_at":              record.LastSeenAt,
		"last_seen_age_seconds":     record.LastSeenAgeSeconds,
		"heartbeat_missing":         record.HeartbeatMissing,
		"heartbeat_stale":           record.HeartbeatStale,
		"lease_owner":               record.LeaseOwner,
		"lease_token_hash":          record.LeaseTokenHash,
		"lease_until":               record.LeaseUntil,
		"lease_updated_at":          record.LeaseUpdatedAt,
		"lease_active":              record.LeaseActive,
		"lease_missing":             record.LeaseMissing,
		"lease_expired":             record.LeaseExpired,
		"lease_renewal_recommended": record.LeaseRenewalRecommended,
		"lease_expires_in_seconds":  record.LeaseExpiresInSeconds,
		"lease_age_seconds":         record.LeaseAgeSeconds,
		"status":                    record.Status,
		"cursor_found":              record.CursorFound,
		"has_pending":               record.HasPending,
		"pending_events":            record.PendingEvents,
		"attention_required":        record.AttentionRequired,
		"attention_reasons":         record.AttentionReasons,
		"alert_severity":            record.AlertSeverity,
		"alert_policy_matches":      record.AlertPolicyMatches,
		"lag_seconds":               record.LagSeconds,
	}
	if strings.TrimSpace(record.NextEventID) != "" {
		row["next_event_id"] = strings.TrimSpace(record.NextEventID)
		row["next_occurred_at"] = record.NextOccurredAt
	}
	if strings.TrimSpace(record.LastEventID) != "" {
		row["last_event_id"] = strings.TrimSpace(record.LastEventID)
		row["last_occurred_at"] = record.LastOccurredAt
	}
	return row
}

func gatewayPolicyIncidentHistoryCheckpointAttentionEventCheckpoints(records []gatewayPolicyIncidentHistoryCheckpointView, maxCheckpoints int) []gatewayPolicyIncidentHistoryCheckpointView {
	if maxCheckpoints <= 0 || len(records) <= maxCheckpoints {
		return records
	}
	return records[:maxCheckpoints]
}

func gatewayPolicyIncidentHistoryCheckpointAttentionEventData(record gatewayPolicyIncidentHistoryCheckpointView, options gatewayPolicyIncidentHistoryCheckpointListOptions) map[string]interface{} {
	data := gatewayPolicyIncidentHistoryCheckpointAttentionRow(record)
	data["checkpoint"] = options.Consumer
	data["owner_filter"] = options.Owner
	data["purpose_filter"] = options.Purpose
	data["escalation_team_filter"] = options.EscalationTeam
	data["service_tier_filter"] = options.ServiceTier
	data["lease_owner_filter"] = options.LeaseOwner
	data["pending_only"] = options.PendingOnly
	data["attention_only"] = true
	data["leased_only"] = options.LeasedOnly
	data["active_lease_only"] = options.ActiveLeaseOnly
	data["missing_lease_only"] = options.MissingLeaseOnly
	data["expired_lease_only"] = options.ExpiredLeaseOnly
	data["lease_renew_within"] = options.LeaseRenewWithinSource
	data["lease_renewal_recommended_only"] = options.LeaseRenewalRecommendedOnly
	data["min_alert_severity"] = options.MinAlertSeverity
	data["alert_policy_filter"] = options.AlertPolicy
	data["alert_policy_reason_filter"] = options.AlertPolicyReason
	data["attention_reason_filter"] = options.AttentionReason
	data["min_pending"] = options.MinPending
	data["lag_after"] = options.LagAfterSource
	data["heartbeat_after"] = options.HeartbeatAfterSource
	return data
}

type gatewayPolicyIncidentHistoryCheckpointAttentionNotificationState struct {
	Key               string
	Checksum          string
	OnlyOnChange      bool
	MinInterval       time.Duration
	MinIntervalSource string
	Force             bool
	Suppressed        bool
	SuppressedReason  string
	LastNotifiedAt    time.Time
	NextNotifyAfter   time.Time
}

func (api *ManagementAPI) gatewayPolicyIncidentHistoryCheckpointAttentionNotificationState(r *http.Request, options gatewayPolicyIncidentHistoryCheckpointListOptions, records []gatewayPolicyIncidentHistoryCheckpointView, maxCheckpoints int, topLimit int, now time.Time) gatewayPolicyIncidentHistoryCheckpointAttentionNotificationState {
	minInterval, minIntervalSource := parseDurationQuery(r, "min_interval", 0, "")
	state := gatewayPolicyIncidentHistoryCheckpointAttentionNotificationState{
		Key:               gatewayPolicyIncidentHistoryCheckpointAttentionNotificationKey(options, maxCheckpoints, topLimit),
		Checksum:          gatewayPolicyIncidentHistoryCheckpointAttentionChecksum(records, options, topLimit),
		OnlyOnChange:      parseBoolQuery(r, "only_on_change", false),
		MinInterval:       minInterval,
		MinIntervalSource: minIntervalSource,
		Force:             parseBoolQuery(r, "force", false),
	}

	persisted, hasPersisted := api.loadGatewayPolicyIncidentHistoryCheckpointAttentionNotificationRecord(state.Key)
	api.queueDigestNotifyMu.Lock()
	if hasPersisted {
		memoryLastNotifiedAt := api.lastPolicyIncidentAttentionNotificationAt[state.Key]
		memoryChecksum := api.lastPolicyIncidentAttentionNotificationChecksum[state.Key]
		if memoryLastNotifiedAt.IsZero() || persisted.LastNotifiedAt.After(memoryLastNotifiedAt) || persisted.LastNotifiedAt.Equal(memoryLastNotifiedAt) && memoryChecksum == "" {
			api.lastPolicyIncidentAttentionNotificationAt[state.Key] = persisted.LastNotifiedAt
			api.lastPolicyIncidentAttentionNotificationChecksum[state.Key] = persisted.Checksum
		}
	}
	state.LastNotifiedAt = api.lastPolicyIncidentAttentionNotificationAt[state.Key]
	lastChecksum := api.lastPolicyIncidentAttentionNotificationChecksum[state.Key]
	api.queueDigestNotifyMu.Unlock()

	if len(records) == 0 {
		return state
	}
	if state.Force {
		return state
	}
	if state.MinInterval > 0 && !state.LastNotifiedAt.IsZero() && now.Sub(state.LastNotifiedAt) < state.MinInterval {
		state.Suppressed = true
		state.SuppressedReason = "min_interval"
		state.NextNotifyAfter = state.LastNotifiedAt.Add(state.MinInterval)
		return state
	}
	if state.OnlyOnChange && state.Checksum != "" && state.Checksum == lastChecksum {
		state.Suppressed = true
		state.SuppressedReason = "unchanged"
	}
	return state
}

func (api *ManagementAPI) recordGatewayPolicyIncidentHistoryCheckpointAttentionNotificationState(key, checksum string, now time.Time) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	api.queueDigestNotifyMu.Lock()
	api.lastPolicyIncidentAttentionNotificationAt[key] = now
	api.lastPolicyIncidentAttentionNotificationChecksum[key] = checksum
	api.queueDigestNotifyMu.Unlock()

	if err := api.saveGatewayPolicyIncidentHistoryCheckpointAttentionNotificationRecord(key, checksum, now); err != nil {
		if api != nil && api.logger != nil {
			api.logger.Warn("Failed to persist policy incident history checkpoint attention notification state", logging.Error(err))
		}
		return false
	}
	return true
}

func (api *ManagementAPI) loadGatewayPolicyIncidentHistoryCheckpointAttentionNotificationRecord(key string) (policyIncidentAttentionNotificationRecord, bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return policyIncidentAttentionNotificationRecord{}, false
	}
	var record policyIncidentAttentionNotificationRecord
	err := api.effectiveAdminStore().ReadJSONRecord(AdminCollectionNotificationState, gatewayPolicyIncidentHistoryCheckpointAttentionNotificationRecordID(key), &record)
	if err != nil {
		if !isAdminRecordNotFound(err) && api != nil && api.logger != nil {
			api.logger.Warn("Failed to load policy incident history checkpoint attention notification state", logging.Error(err))
		}
		return policyIncidentAttentionNotificationRecord{}, false
	}
	if strings.TrimSpace(record.Key) != key || strings.TrimSpace(record.Kind) != "policy_incident_history_checkpoint_attention" {
		return policyIncidentAttentionNotificationRecord{}, false
	}
	return record, true
}

func (api *ManagementAPI) saveGatewayPolicyIncidentHistoryCheckpointAttentionNotificationRecord(key, checksum string, now time.Time) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	record := policyIncidentAttentionNotificationRecord{
		Version:        1,
		Kind:           "policy_incident_history_checkpoint_attention",
		Key:            key,
		KeyHash:        policyIncidentAttentionNotificationKeyHash(key),
		Checksum:       strings.TrimSpace(checksum),
		LastNotifiedAt: now,
		UpdatedAt:      now,
	}
	_, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionNotificationState, gatewayPolicyIncidentHistoryCheckpointAttentionNotificationRecordID(key), record)
	return err
}

func gatewayPolicyIncidentHistoryCheckpointAttentionNotificationRecordID(key string) string {
	return "policy-incident-history-checkpoint-attention-" + policyIncidentAttentionNotificationKeyHash(key)
}

func gatewayPolicyIncidentHistoryCheckpointAttentionNotificationKey(options gatewayPolicyIncidentHistoryCheckpointListOptions, maxCheckpoints int, topLimit int) string {
	values := []string{
		"kind=policy_incident_history_checkpoint_attention",
		"checkpoint=" + strings.TrimSpace(options.Consumer),
		"owner=" + strings.TrimSpace(options.Owner),
		"purpose=" + strings.TrimSpace(options.Purpose),
		"escalation_team=" + strings.TrimSpace(options.EscalationTeam),
		"service_tier=" + strings.TrimSpace(options.ServiceTier),
		"lease_owner=" + strings.TrimSpace(options.LeaseOwner),
		"status=" + strings.TrimSpace(options.Status),
		"pending_only=" + fmt.Sprint(options.PendingOnly),
		"attention_only=true",
		"leased_only=" + fmt.Sprint(options.LeasedOnly),
		"active_lease_only=" + fmt.Sprint(options.ActiveLeaseOnly),
		"missing_lease_only=" + fmt.Sprint(options.MissingLeaseOnly),
		"expired_lease_only=" + fmt.Sprint(options.ExpiredLeaseOnly),
		"lease_renew_within=" + strings.TrimSpace(options.LeaseRenewWithinSource),
		"lease_renewal_recommended_only=" + fmt.Sprint(options.LeaseRenewalRecommendedOnly),
		"min_alert_severity=" + strings.TrimSpace(options.MinAlertSeverity),
		"alert_policy=" + strings.TrimSpace(options.AlertPolicy),
		"alert_policy_reason=" + strings.TrimSpace(options.AlertPolicyReason),
		"attention_reason=" + strings.TrimSpace(options.AttentionReason),
		"min_pending=" + fmt.Sprint(options.MinPending),
		"lag_after=" + strings.TrimSpace(options.LagAfterSource),
		"heartbeat_after=" + strings.TrimSpace(options.HeartbeatAfterSource),
		"top=" + fmt.Sprint(topLimit),
		"max_checkpoints=" + fmt.Sprint(maxCheckpoints),
	}
	return strings.Join(values, "|")
}

func gatewayPolicyIncidentHistoryCheckpointAttentionChecksum(records []gatewayPolicyIncidentHistoryCheckpointView, options gatewayPolicyIncidentHistoryCheckpointListOptions, topLimit int) string {
	rows := make([]string, 0, len(records))
	for _, record := range records {
		rows = append(rows, strings.Join([]string{
			"consumer=" + strings.TrimSpace(record.Consumer),
			"owner=" + strings.TrimSpace(record.Owner),
			"purpose=" + strings.TrimSpace(record.Purpose),
			"event_id=" + strings.TrimSpace(record.EventID),
			"status=" + strings.TrimSpace(record.Status),
			"pending_events=" + fmt.Sprint(record.PendingEvents),
			"next_event_id=" + strings.TrimSpace(record.NextEventID),
			"last_event_id=" + strings.TrimSpace(record.LastEventID),
			"heartbeat_missing=" + fmt.Sprint(record.HeartbeatMissing),
			"heartbeat_stale=" + fmt.Sprint(record.HeartbeatStale),
			"lease_owner=" + strings.TrimSpace(record.LeaseOwner),
			"lease_token_hash=" + strings.TrimSpace(record.LeaseTokenHash),
			"lease_active=" + fmt.Sprint(record.LeaseActive),
			"lease_missing=" + fmt.Sprint(record.LeaseMissing),
			"lease_expired=" + fmt.Sprint(record.LeaseExpired),
			"lease_renewal_recommended=" + fmt.Sprint(record.LeaseRenewalRecommended),
			"attention_reasons=" + strings.Join(record.AttentionReasons, ","),
			"alert_policy_matches=" + gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatchChecksum(record.AlertPolicyMatches),
		}, "|"))
	}
	sort.Strings(rows)
	payload := strings.Join([]string{
		"owner=" + strings.TrimSpace(options.Owner),
		"purpose=" + strings.TrimSpace(options.Purpose),
		"escalation_team=" + strings.TrimSpace(options.EscalationTeam),
		"service_tier=" + strings.TrimSpace(options.ServiceTier),
		"lease_owner=" + strings.TrimSpace(options.LeaseOwner),
		"leased_only=" + fmt.Sprint(options.LeasedOnly),
		"active_lease_only=" + fmt.Sprint(options.ActiveLeaseOnly),
		"missing_lease_only=" + fmt.Sprint(options.MissingLeaseOnly),
		"expired_lease_only=" + fmt.Sprint(options.ExpiredLeaseOnly),
		"lease_renew_within=" + strings.TrimSpace(options.LeaseRenewWithinSource),
		"lease_renewal_recommended_only=" + fmt.Sprint(options.LeaseRenewalRecommendedOnly),
		"min_alert_severity=" + strings.TrimSpace(options.MinAlertSeverity),
		"alert_policy=" + strings.TrimSpace(options.AlertPolicy),
		"alert_policy_reason=" + strings.TrimSpace(options.AlertPolicyReason),
		"attention_reason=" + strings.TrimSpace(options.AttentionReason),
		"lag_after=" + strings.TrimSpace(options.LagAfterSource),
		"heartbeat_after=" + strings.TrimSpace(options.HeartbeatAfterSource),
		"top=" + fmt.Sprint(topLimit),
	}, "|") + "\n" + strings.Join(rows, "\n")
	return policyIncidentAttentionNotificationKeyHash(payload)
}

func gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatchChecksum(matches []gatewayPolicyIncidentHistoryCheckpointAlertPolicyMatch) string {
	if len(matches) == 0 {
		return ""
	}
	rows := make([]string, 0, len(matches))
	for _, match := range matches {
		reasons := append([]string(nil), match.Reasons...)
		sort.Strings(reasons)
		rows = append(rows, strings.Join([]string{
			"name=" + strings.TrimSpace(match.Name),
			"severity=" + strings.TrimSpace(match.Severity),
			"owner=" + strings.TrimSpace(match.Owner),
			"purpose=" + strings.TrimSpace(match.Purpose),
			"runbook_url=" + strings.TrimSpace(match.RunbookURL),
			"escalation_team=" + strings.TrimSpace(match.EscalationTeam),
			"service_tier=" + strings.TrimSpace(match.ServiceTier),
			"business_impact=" + strings.TrimSpace(match.BusinessImpact),
			"remediation_hint=" + strings.TrimSpace(match.RemediationHint),
			"reasons=" + strings.Join(reasons, ","),
		}, ","))
	}
	sort.Strings(rows)
	return strings.Join(rows, ";")
}
