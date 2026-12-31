package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/core/gateway"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/gorilla/mux"
)

const defaultPolicyIncidentAttentionAfter = 15 * time.Minute

func (api *ManagementAPI) getGatewayPolicyIncidents(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	attentionAfter, attentionAfterSource, attentionOnly := parsePolicyIncidentAttentionQuery(r)
	incidents := api.collectGatewayPolicyIncidents(r, now)
	response := map[string]interface{}{
		"total_incidents":         len(incidents),
		"incidents":               incidents,
		"generated_at":            now,
		"attention_after":         attentionAfterSource,
		"attention_after_seconds": int(attentionAfter.Seconds()),
		"attention_only":          attentionOnly,
	}
	for key, value := range policyIncidentOwnershipSummary(incidents) {
		response[key] = value
	}
	for key, value := range policyIncidentAttentionSummary(incidents) {
		response[key] = value
	}
	api.writeJSON(w, response)
}

func (api *ManagementAPI) refreshGatewayPolicyIncidents(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	dryRun := parseBoolQuery(r, "dry_run", false)
	attentionAfter, attentionAfterSource, attentionOnly := parsePolicyIncidentAttentionQuery(r)
	refresh, previewState := api.refreshGatewayPolicyIncidentStateFromRequest(r, now, parseBoolQuery(r, "emit_events", false), dryRun)
	incidents := api.collectGatewayPolicyIncidents(r, now)
	if dryRun {
		incidents = collectGatewayPolicyIncidentsFromState(previewState, r, now)
	}
	response := map[string]interface{}{
		"total_incidents":         len(incidents),
		"incidents":               incidents,
		"generated_at":            now,
		"dry_run":                 dryRun,
		"attention_after":         attentionAfterSource,
		"attention_after_seconds": int(attentionAfter.Seconds()),
		"attention_only":          attentionOnly,
	}
	for key, value := range policyIncidentOwnershipSummary(incidents) {
		response[key] = value
	}
	for key, value := range policyIncidentAttentionSummary(incidents) {
		response[key] = value
	}
	for key, value := range refresh {
		response[key] = value
	}
	api.writeJSON(w, response)
}

func (api *ManagementAPI) notifyGatewayPolicyIncidentAttention(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	dryRun := parseBoolQuery(r, "dry_run", false)
	attentionAfter, attentionAfterSource, _ := parsePolicyIncidentAttentionQuery(r)
	refresh := map[string]interface{}{}
	var previewState map[string]gatewayPolicyAlertIncidentState
	if parseBoolQuery(r, "refresh", false) {
		emitRefreshEvents := parseBoolQuery(r, "emit_events", false)
		refresh, previewState = api.refreshGatewayPolicyIncidentStateFromRequest(r, now, emitRefreshEvents, dryRun)
	}

	incidents := api.collectGatewayPolicyIncidents(r, now)
	if dryRun && previewState != nil {
		incidents = collectGatewayPolicyIncidentsFromState(previewState, r, now)
	}
	incidents = policyIncidentAttentionOnly(incidents)
	data := policyIncidentAttentionDigestData(incidents, attentionAfter, attentionAfterSource, now)
	notifyState := api.policyIncidentAttentionNotificationState(r, incidents, attentionAfterSource, now)
	maxIncidentEvents := parsePositiveIntQuery(r, "max_incidents", 0)
	incidentEvents := policyIncidentAttentionEventIncidents(incidents, maxIncidentEvents)
	shouldNotify := len(incidents) > 0 && !notifyState.Suppressed

	digestDeliveries := 0
	incidentDeliveries := 0
	attentionStatePersisted := false
	if shouldNotify && !dryRun {
		digestDeliveries = api.emitManagementEvent(managementWebhookEvent{
			Event:      "gateway.policy_incident_attention_digest",
			OccurredAt: now,
			Data:       data,
		})
		for _, incident := range incidentEvents {
			incidentDeliveries += api.emitManagementEvent(managementWebhookEvent{
				Event:      "gateway.policy_incident_attention",
				OccurredAt: now,
				Data:       policyIncidentAttentionEventData(incident, attentionAfter, attentionAfterSource),
			})
		}
		attentionStatePersisted = api.recordPolicyIncidentAttentionNotificationState(notifyState.Key, notifyState.Checksum, now)
	}

	wouldDigestEventCount := 0
	wouldIncidentEventCount := 0
	if shouldNotify {
		wouldDigestEventCount = 1
		wouldIncidentEventCount = len(incidentEvents)
	}

	response := make(map[string]interface{}, len(data)+len(refresh)+16)
	for key, value := range data {
		response[key] = value
	}
	for key, value := range refresh {
		response[key] = value
	}
	response["dry_run"] = dryRun
	response["digest_deliveries"] = digestDeliveries
	response["incident_deliveries"] = incidentDeliveries
	response["would_digest_event_count"] = wouldDigestEventCount
	response["would_incident_event_count"] = wouldIncidentEventCount
	response["max_incidents"] = maxIncidentEvents
	response["notified_incident_count"] = len(incidentEvents)
	response["skipped_incident_count"] = len(incidents) - len(incidentEvents)
	response["incident_events_truncated"] = len(incidentEvents) < len(incidents)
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

func (api *ManagementAPI) refreshGatewayPolicyIncidentStateFromRequest(r *http.Request, now time.Time, emitEvents bool, dryRun bool) (map[string]interface{}, map[string]gatewayPolicyAlertIncidentState) {
	window, windowSource, minCount, includeAudit := parseGatewayPolicyAlertQuery(r)
	minSeverity := normalizeSLABreachTier(r.URL.Query().Get("min_severity"))
	summary := api.gateway.PolicyAlertSummaryWithOptions(window, minCount, gateway.PolicyAlertOptions{IncludeAudit: includeAudit})
	summary.Window = windowSource
	summary = filterPolicyAlertSummaryBySeverity(summary, minSeverity)

	var previewState map[string]gatewayPolicyAlertIncidentState
	var openedEvents, stageChangedEvents, resolvedEvents []managementWebhookEvent
	persistence := api.policyIncidentPersistenceSummary()
	if dryRun {
		openedEvents, stageChangedEvents, resolvedEvents, previewState = api.previewGatewayPolicyAlertIncidentState(summary.Alerts, now)
	} else {
		openedEvents, stageChangedEvents, resolvedEvents, persistence = api.updateGatewayPolicyAlertIncidentState(summary.Alerts, now)
	}

	emitEvents = emitEvents && !dryRun
	if emitEvents {
		openedEvents = api.filterPolicyIncidentEventsBySnooze(openedEvents, now)
		stageChangedEvents = api.filterPolicyIncidentEventsBySnooze(stageChangedEvents, now)
		for _, event := range openedEvents {
			api.emitManagementEvent(event)
		}
		for _, event := range stageChangedEvents {
			api.emitManagementEvent(event)
		}
		for _, event := range resolvedEvents {
			api.emitManagementEvent(event)
		}
	}
	response := map[string]interface{}{
		"refreshed":                             true,
		"refresh_dry_run":                       dryRun,
		"refresh_window":                        windowSource,
		"refresh_min_count":                     minCount,
		"refresh_include_audit":                 includeAudit,
		"refresh_min_severity":                  minSeverity,
		"refresh_alert_count":                   summary.TotalAlerts,
		"refresh_opened_count":                  len(openedEvents),
		"refresh_stage_changed_count":           len(stageChangedEvents),
		"refresh_resolved_count":                len(resolvedEvents),
		"refresh_emitted_events":                emitEvents,
		"refresh_evaluated_at":                  now,
		"refresh_alerts_by_severity":            summary.BySeverity,
		"refresh_policy_alert_summary":          summary,
		"incident_state_persistence_configured": persistence.Configured,
		"incident_state_persisted":              persistence.persisted(),
		"incident_state_saved_count":            persistence.SavedCount,
		"incident_state_removed_count":          persistence.RemovedCount,
		"incident_state_persist_failed_count":   persistence.FailedCount,
		"incident_history_store_configured":     persistence.HistoryConfigured,
		"incident_history_recorded_count":       persistence.HistoryRecordedCount,
		"incident_history_persist_failed_count": persistence.HistoryPersistFailedCount,
	}
	if dryRun && parseBoolQuery(r, "emit_events", false) {
		response["refresh_emit_events_suppressed_by_dry_run"] = true
	}
	return response, previewState
}

func (api *ManagementAPI) collectGatewayPolicyIncidents(r *http.Request, now time.Time) []map[string]interface{} {
	api.queueDigestNotifyMu.Lock()
	state := cloneGatewayPolicyAlertIncidentState(api.policyAlertIncidentState)
	api.queueDigestNotifyMu.Unlock()
	return collectGatewayPolicyIncidentsFromState(state, r, now)
}

func collectGatewayPolicyIncidentsFromState(state map[string]gatewayPolicyAlertIncidentState, r *http.Request, now time.Time) []map[string]interface{} {
	severityFilter := normalizeSLABreachTier(r.URL.Query().Get("severity"))
	serviceNameFilter := strings.TrimSpace(r.URL.Query().Get("service_name"))
	routePathFilter := strings.TrimSpace(r.URL.Query().Get("route_path"))
	reasonFilter := strings.TrimSpace(r.URL.Query().Get("reason"))
	assignedToFilter := strings.TrimSpace(r.URL.Query().Get("assigned_to"))
	if assignedToFilter == "" {
		assignedToFilter = strings.TrimSpace(r.URL.Query().Get("assignee"))
	}
	unassignedOnly := parseBoolQuery(r, "unassigned", false)
	attentionAfter, _, attentionOnly := parsePolicyIncidentAttentionQuery(r)
	auditFilterValue := strings.TrimSpace(r.URL.Query().Get("audit"))
	auditFilterSet := auditFilterValue != ""
	auditFilter := parseBoolQuery(r, "audit", false)

	incidents := make([]map[string]interface{}, 0, len(state))
	for _, incidentState := range state {
		incident := buildGatewayPolicyAlertIncidentData(incidentState, incidentState.LastCount, incidentState.Severity, now)
		annotatePolicyIncidentAttention(incident, attentionAfter)
		if severityFilter != "" && normalizeSLABreachTier(fmt.Sprint(incident["severity"])) != severityFilter {
			continue
		}
		if serviceNameFilter != "" && strings.TrimSpace(fmt.Sprint(incident["service_name"])) != serviceNameFilter {
			continue
		}
		if routePathFilter != "" && strings.TrimSpace(fmt.Sprint(incident["route_path"])) != routePathFilter {
			continue
		}
		if reasonFilter != "" && strings.TrimSpace(fmt.Sprint(incident["reason"])) != reasonFilter {
			continue
		}
		assignedTo := strings.TrimSpace(fmt.Sprint(incident["assigned_to"]))
		if assignedToFilter != "" && assignedTo != assignedToFilter {
			continue
		}
		if unassignedOnly && assignedTo != "" {
			continue
		}
		if auditFilterSet {
			audit, _ := incident["audit"].(bool)
			if audit != auditFilter {
				continue
			}
		}
		if attentionOnly && !boolValue(incident["needs_attention"]) {
			continue
		}
		incidents = append(incidents, incident)
	}

	sort.Slice(incidents, func(i, j int) bool {
		leftSeverity := normalizeSLABreachTier(fmt.Sprint(incidents[i]["severity"]))
		rightSeverity := normalizeSLABreachTier(fmt.Sprint(incidents[j]["severity"]))
		if slaBreachTierRank(leftSeverity) == slaBreachTierRank(rightSeverity) {
			leftAge := 0.0
			if value, ok := incidents[i]["incident_age_seconds"].(float64); ok {
				leftAge = value
			}
			rightAge := 0.0
			if value, ok := incidents[j]["incident_age_seconds"].(float64); ok {
				rightAge = value
			}
			if leftAge == rightAge {
				return strings.TrimSpace(fmt.Sprint(incidents[i]["incident_id"])) < strings.TrimSpace(fmt.Sprint(incidents[j]["incident_id"]))
			}
			return leftAge > rightAge
		}
		return slaBreachTierRank(leftSeverity) > slaBreachTierRank(rightSeverity)
	})
	return incidents
}

func parsePolicyIncidentAttentionQuery(r *http.Request) (time.Duration, string, bool) {
	attentionAfter, attentionAfterSource := parseDurationQuery(r, "attention_after", defaultPolicyIncidentAttentionAfter, "15m")
	return attentionAfter, attentionAfterSource, parseBoolQuery(r, "attention_only", false)
}

func policyIncidentOwnershipSummary(incidents []map[string]interface{}) map[string]interface{} {
	assignedCount := 0
	unassignedCount := 0
	byAssignee := make(map[string]int)
	for _, incident := range incidents {
		assignedTo := strings.TrimSpace(fmt.Sprint(incident["assigned_to"]))
		if assignedTo == "" {
			unassignedCount++
			continue
		}
		assignedCount++
		byAssignee[assignedTo]++
	}
	return map[string]interface{}{
		"assigned_count":   assignedCount,
		"unassigned_count": unassignedCount,
		"by_assignee":      byAssignee,
	}
}

func policyIncidentAttentionOnly(incidents []map[string]interface{}) []map[string]interface{} {
	filtered := make([]map[string]interface{}, 0, len(incidents))
	for _, incident := range incidents {
		if boolValue(incident["needs_attention"]) {
			filtered = append(filtered, incident)
		}
	}
	return filtered
}

func policyIncidentAttentionEventIncidents(incidents []map[string]interface{}, maxIncidents int) []map[string]interface{} {
	if maxIncidents <= 0 || len(incidents) <= maxIncidents {
		return incidents
	}
	return incidents[:maxIncidents]
}

func policyIncidentAttentionDigestData(incidents []map[string]interface{}, attentionAfter time.Duration, attentionAfterSource string, now time.Time) map[string]interface{} {
	data := map[string]interface{}{
		"total_incidents":         len(incidents),
		"incidents":               incidents,
		"generated_at":            now,
		"attention_after":         attentionAfterSource,
		"attention_after_seconds": int(attentionAfter.Seconds()),
		"attention_only":          true,
	}
	for key, value := range policyIncidentOwnershipSummary(incidents) {
		data[key] = value
	}
	for key, value := range policyIncidentAttentionSummary(incidents) {
		data[key] = value
	}
	return data
}

func policyIncidentAttentionEventData(incident map[string]interface{}, attentionAfter time.Duration, attentionAfterSource string) map[string]interface{} {
	data := make(map[string]interface{}, len(incident)+2)
	for key, value := range incident {
		data[key] = value
	}
	data["attention_after"] = attentionAfterSource
	data["attention_after_seconds"] = int(attentionAfter.Seconds())
	return data
}

type policyIncidentAttentionNotificationState struct {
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

type policyIncidentAttentionNotificationRecord struct {
	Version        int       `json:"version"`
	Kind           string    `json:"kind"`
	Key            string    `json:"key"`
	KeyHash        string    `json:"key_hash"`
	Checksum       string    `json:"checksum"`
	LastNotifiedAt time.Time `json:"last_notified_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (api *ManagementAPI) policyIncidentAttentionNotificationState(r *http.Request, incidents []map[string]interface{}, attentionAfterSource string, now time.Time) policyIncidentAttentionNotificationState {
	minInterval, minIntervalSource := parseDurationQuery(r, "min_interval", 0, "")
	state := policyIncidentAttentionNotificationState{
		Key:               policyIncidentAttentionNotificationKey(r, attentionAfterSource),
		Checksum:          policyIncidentAttentionChecksum(incidents, attentionAfterSource),
		OnlyOnChange:      parseBoolQuery(r, "only_on_change", false),
		MinInterval:       minInterval,
		MinIntervalSource: minIntervalSource,
		Force:             parseBoolQuery(r, "force", false),
	}

	persisted, hasPersisted := api.loadPolicyIncidentAttentionNotificationRecord(state.Key)
	api.queueDigestNotifyMu.Lock()
	if hasPersisted {
		memoryLastNotifiedAt := api.lastPolicyIncidentAttentionNotificationAt[state.Key]
		memoryChecksum := api.lastPolicyIncidentAttentionNotificationChecksum[state.Key]
		if memoryLastNotifiedAt.IsZero() || persisted.LastNotifiedAt.After(memoryLastNotifiedAt) || (persisted.LastNotifiedAt.Equal(memoryLastNotifiedAt) && memoryChecksum == "") {
			api.lastPolicyIncidentAttentionNotificationAt[state.Key] = persisted.LastNotifiedAt
			api.lastPolicyIncidentAttentionNotificationChecksum[state.Key] = persisted.Checksum
		}
	}
	state.LastNotifiedAt = api.lastPolicyIncidentAttentionNotificationAt[state.Key]
	lastChecksum := api.lastPolicyIncidentAttentionNotificationChecksum[state.Key]
	api.queueDigestNotifyMu.Unlock()

	if len(incidents) == 0 {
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

func (api *ManagementAPI) recordPolicyIncidentAttentionNotificationState(key, checksum string, now time.Time) bool {
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	api.queueDigestNotifyMu.Lock()
	api.lastPolicyIncidentAttentionNotificationAt[key] = now
	api.lastPolicyIncidentAttentionNotificationChecksum[key] = checksum
	api.queueDigestNotifyMu.Unlock()

	if err := api.savePolicyIncidentAttentionNotificationRecord(key, checksum, now); err != nil {
		if api != nil && api.logger != nil {
			api.logger.Warn("Failed to persist policy incident attention notification state", logging.Error(err))
		}
		return false
	}
	return true
}

func (api *ManagementAPI) loadPolicyIncidentAttentionNotificationRecord(key string) (policyIncidentAttentionNotificationRecord, bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return policyIncidentAttentionNotificationRecord{}, false
	}
	var record policyIncidentAttentionNotificationRecord
	err := api.effectiveAdminStore().ReadJSONRecord(AdminCollectionNotificationState, policyIncidentAttentionNotificationRecordID(key), &record)
	if err != nil {
		if !isAdminRecordNotFound(err) && api != nil && api.logger != nil {
			api.logger.Warn("Failed to load policy incident attention notification state", logging.Error(err))
		}
		return policyIncidentAttentionNotificationRecord{}, false
	}
	if strings.TrimSpace(record.Key) != key {
		return policyIncidentAttentionNotificationRecord{}, false
	}
	return record, true
}

func (api *ManagementAPI) savePolicyIncidentAttentionNotificationRecord(key, checksum string, now time.Time) error {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}
	record := policyIncidentAttentionNotificationRecord{
		Version:        1,
		Kind:           "policy_incident_attention",
		Key:            key,
		KeyHash:        policyIncidentAttentionNotificationKeyHash(key),
		Checksum:       strings.TrimSpace(checksum),
		LastNotifiedAt: now,
		UpdatedAt:      now,
	}
	_, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionNotificationState, policyIncidentAttentionNotificationRecordID(key), record)
	return err
}

func policyIncidentAttentionNotificationRecordID(key string) string {
	return "policy-incident-attention-" + policyIncidentAttentionNotificationKeyHash(key)
}

func policyIncidentAttentionNotificationKeyHash(key string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(key)))
	return hex.EncodeToString(sum[:])
}

func policyIncidentAttentionNotificationKey(r *http.Request, attentionAfterSource string) string {
	values := []string{
		"severity=" + normalizeSLABreachTier(r.URL.Query().Get("severity")),
		"service_name=" + strings.TrimSpace(r.URL.Query().Get("service_name")),
		"route_path=" + strings.TrimSpace(r.URL.Query().Get("route_path")),
		"reason=" + strings.TrimSpace(r.URL.Query().Get("reason")),
		"audit=" + strings.TrimSpace(r.URL.Query().Get("audit")),
		"assigned_to=" + strings.TrimSpace(r.URL.Query().Get("assigned_to")),
		"assignee=" + strings.TrimSpace(r.URL.Query().Get("assignee")),
		"unassigned=" + fmt.Sprint(parseBoolQuery(r, "unassigned", false)),
		"attention_after=" + strings.TrimSpace(attentionAfterSource),
		"max_incidents=" + fmt.Sprint(parsePositiveIntQuery(r, "max_incidents", 0)),
	}
	return strings.Join(values, "|")
}

func policyIncidentAttentionChecksum(incidents []map[string]interface{}, attentionAfterSource string) string {
	rows := make([]map[string]interface{}, 0, len(incidents))
	for _, incident := range incidents {
		rows = append(rows, map[string]interface{}{
			"incident_id":       strings.TrimSpace(fmt.Sprint(incident["incident_id"])),
			"severity":          strings.TrimSpace(fmt.Sprint(incident["severity"])),
			"service_name":      strings.TrimSpace(fmt.Sprint(incident["service_name"])),
			"route_path":        strings.TrimSpace(fmt.Sprint(incident["route_path"])),
			"reason":            strings.TrimSpace(fmt.Sprint(incident["reason"])),
			"count":             intValue(incident["count"]),
			"assigned_to":       strings.TrimSpace(fmt.Sprint(incident["assigned_to"])),
			"acknowledged":      boolValue(incident["acknowledged"]),
			"snoozed":           boolValue(incident["snoozed"]),
			"attention_reasons": stringSliceValue(incident["attention_reasons"]),
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		return strings.TrimSpace(fmt.Sprint(rows[i]["incident_id"])) < strings.TrimSpace(fmt.Sprint(rows[j]["incident_id"]))
	})
	payload := map[string]interface{}{
		"attention_after": strings.TrimSpace(attentionAfterSource),
		"incidents":       rows,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func annotatePolicyIncidentAttention(incident map[string]interface{}, attentionAfter time.Duration) {
	reasons := policyIncidentAttentionReasons(incident, attentionAfter)
	incident["needs_attention"] = len(reasons) > 0
	incident["attention_reasons"] = reasons
}

func policyIncidentAttentionReasons(incident map[string]interface{}, attentionAfter time.Duration) []string {
	if boolValue(incident["snoozed"]) {
		return nil
	}

	reasons := make([]string, 0, 3)
	severity := normalizeSLABreachTier(fmt.Sprint(incident["severity"]))
	acknowledged := boolValue(incident["acknowledged"])
	assignedTo := strings.TrimSpace(fmt.Sprint(incident["assigned_to"]))
	ageSeconds := policyIncidentAgeSeconds(incident)

	if severity == "critical" && !acknowledged {
		reasons = append(reasons, "critical_unacknowledged")
	}
	if attentionAfter > 0 && ageSeconds >= attentionAfter.Seconds() {
		if assignedTo == "" {
			reasons = append(reasons, "unassigned_stale")
		}
		if !acknowledged {
			reasons = append(reasons, "unacknowledged_stale")
		}
	}
	return reasons
}

func policyIncidentAttentionSummary(incidents []map[string]interface{}) map[string]interface{} {
	attentionCount := 0
	unassignedAttentionCount := 0
	unacknowledgedAttentionCount := 0
	criticalAttentionCount := 0
	byAssignee := make(map[string]int)
	byReason := make(map[string]int)
	var oldest map[string]interface{}
	oldestAge := -1.0

	for _, incident := range incidents {
		if !boolValue(incident["needs_attention"]) {
			continue
		}
		attentionCount++
		assignedTo := strings.TrimSpace(fmt.Sprint(incident["assigned_to"]))
		if assignedTo == "" {
			assignedTo = "unassigned"
			unassignedAttentionCount++
		}
		byAssignee[assignedTo]++
		if !boolValue(incident["acknowledged"]) {
			unacknowledgedAttentionCount++
		}
		if normalizeSLABreachTier(fmt.Sprint(incident["severity"])) == "critical" {
			criticalAttentionCount++
		}
		for _, reason := range stringSliceValue(incident["attention_reasons"]) {
			byReason[reason]++
		}
		ageSeconds := policyIncidentAgeSeconds(incident)
		if oldest == nil || ageSeconds > oldestAge {
			oldestAge = ageSeconds
			oldest = policyIncidentAttentionSummaryRow(incident, ageSeconds)
		}
	}
	if oldest == nil {
		oldest = map[string]interface{}{}
	}

	return map[string]interface{}{
		"attention_count":                attentionCount,
		"unassigned_attention_count":     unassignedAttentionCount,
		"unacknowledged_attention_count": unacknowledgedAttentionCount,
		"critical_attention_count":       criticalAttentionCount,
		"attention_by_assignee":          byAssignee,
		"attention_by_reason":            byReason,
		"oldest_attention_incident":      oldest,
	}
}

func policyIncidentAttentionSummaryRow(incident map[string]interface{}, ageSeconds float64) map[string]interface{} {
	return map[string]interface{}{
		"incident_id":          strings.TrimSpace(fmt.Sprint(incident["incident_id"])),
		"severity":             strings.TrimSpace(fmt.Sprint(incident["severity"])),
		"service_name":         strings.TrimSpace(fmt.Sprint(incident["service_name"])),
		"route_path":           strings.TrimSpace(fmt.Sprint(incident["route_path"])),
		"reason":               strings.TrimSpace(fmt.Sprint(incident["reason"])),
		"assigned_to":          strings.TrimSpace(fmt.Sprint(incident["assigned_to"])),
		"incident_age_seconds": ageSeconds,
		"attention_reasons":    stringSliceValue(incident["attention_reasons"]),
	}
}

func policyIncidentAgeSeconds(incident map[string]interface{}) float64 {
	switch value := incident["incident_age_seconds"].(type) {
	case float64:
		return value
	case int:
		return float64(value)
	case int64:
		return float64(value)
	default:
		return 0
	}
}

func (api *ManagementAPI) acknowledgeGatewayPolicyIncident(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	incidentID := strings.TrimSpace(vars["id"])
	if incidentID == "" {
		api.writeManagedError(w, managedRequiredFieldError("Incident ID is required"), http.StatusBadRequest)
		return
	}

	var request struct {
		Reviewer string `json:"reviewer"`
		Note     string `json:"note"`
	}
	if r.Body != nil {
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil && err != io.EOF {
			api.writeManagedError(w, managedValidationError("Invalid acknowledgement payload", err), http.StatusBadRequest)
			return
		}
	}

	reviewer := strings.TrimSpace(request.Reviewer)
	if reviewer == "" {
		reviewer = strings.TrimSpace(r.URL.Query().Get("reviewer"))
	}
	if reviewer == "" {
		api.writeManagedError(w, managedRequiredFieldError("Reviewer is required to acknowledge a policy incident"), http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(request.Note)
	if note == "" {
		note = strings.TrimSpace(r.URL.Query().Get("note"))
	}

	now := time.Now().UTC()
	var updated gatewayPolicyAlertIncidentState
	var updatedKey string
	var found bool

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.policyAlertIncidentState {
		if strings.TrimSpace(state.IncidentID) != incidentID {
			continue
		}
		state.AcknowledgedAt = now
		state.AcknowledgedBy = reviewer
		state.AcknowledgeNote = note
		api.policyAlertIncidentState[key] = state
		updated = state
		updatedKey = key
		found = true
		break
	}
	api.queueDigestNotifyMu.Unlock()

	if !found {
		api.writeManagedError(w, managedError("incident_not_found", "Policy incident not found", nil), http.StatusNotFound)
		return
	}
	incidentStatePersisted := api.saveGatewayPolicyAlertIncidentRecord(updatedKey, updated, now)

	payload := buildGatewayPolicyAlertIncidentData(updated, updated.LastCount, updated.Severity, now)
	payload["reviewer"] = reviewer
	payload["note"] = note
	payload["incident_state_persisted"] = incidentStatePersisted
	incidentHistoryRecorded := api.recordGatewayPolicyIncidentHistoryFromEvent(managementWebhookEvent{
		Event:      "gateway.policy_alert_acknowledged",
		OccurredAt: now,
		Data:       payload,
	}, "acknowledged")
	payload["incident_history_recorded"] = incidentHistoryRecorded
	api.emitManagementEvent(managementWebhookEvent{
		Event:      "gateway.policy_alert_acknowledged",
		OccurredAt: now,
		Data:       payload,
	})

	api.writeJSON(w, APIResponse{
		Success: true,
		Message: "Policy incident acknowledged successfully",
		Data:    payload,
	})
}

func (api *ManagementAPI) assignGatewayPolicyIncident(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	incidentID := strings.TrimSpace(vars["id"])
	if incidentID == "" {
		api.writeManagedError(w, managedRequiredFieldError("Incident ID is required"), http.StatusBadRequest)
		return
	}

	var request struct {
		Assignee string `json:"assignee"`
		Reviewer string `json:"reviewer"`
		Note     string `json:"note"`
	}
	if r.Body != nil {
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil && err != io.EOF {
			api.writeManagedError(w, managedValidationError("Invalid assignment payload", err), http.StatusBadRequest)
			return
		}
	}

	assignee := strings.TrimSpace(request.Assignee)
	if assignee == "" {
		assignee = strings.TrimSpace(r.URL.Query().Get("assignee"))
	}
	if assignee == "" {
		api.writeManagedError(w, managedRequiredFieldError("Assignee is required to assign a policy incident"), http.StatusBadRequest)
		return
	}
	reviewer := strings.TrimSpace(request.Reviewer)
	if reviewer == "" {
		reviewer = strings.TrimSpace(r.URL.Query().Get("reviewer"))
	}
	if reviewer == "" {
		api.writeManagedError(w, managedRequiredFieldError("Reviewer is required to assign a policy incident"), http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(request.Note)
	if note == "" {
		note = strings.TrimSpace(r.URL.Query().Get("note"))
	}

	now := time.Now().UTC()
	var updated gatewayPolicyAlertIncidentState
	var updatedKey string
	var found bool

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.policyAlertIncidentState {
		if strings.TrimSpace(state.IncidentID) != incidentID {
			continue
		}
		state.AssignedAt = now
		state.AssignedTo = assignee
		state.AssignedBy = reviewer
		state.AssignmentNote = note
		api.policyAlertIncidentState[key] = state
		updated = state
		updatedKey = key
		found = true
		break
	}
	api.queueDigestNotifyMu.Unlock()

	if !found {
		api.writeManagedError(w, managedError("incident_not_found", "Policy incident not found", nil), http.StatusNotFound)
		return
	}
	incidentStatePersisted := api.saveGatewayPolicyAlertIncidentRecord(updatedKey, updated, now)

	payload := buildGatewayPolicyAlertIncidentData(updated, updated.LastCount, updated.Severity, now)
	payload["assignee"] = assignee
	payload["reviewer"] = reviewer
	payload["note"] = note
	payload["incident_state_persisted"] = incidentStatePersisted
	incidentHistoryRecorded := api.recordGatewayPolicyIncidentHistoryFromEvent(managementWebhookEvent{
		Event:      "gateway.policy_alert_assigned",
		OccurredAt: now,
		Data:       payload,
	}, "assigned")
	payload["incident_history_recorded"] = incidentHistoryRecorded
	api.emitManagementEvent(managementWebhookEvent{
		Event:      "gateway.policy_alert_assigned",
		OccurredAt: now,
		Data:       payload,
	})

	api.writeJSON(w, APIResponse{
		Success: true,
		Message: "Policy incident assigned successfully",
		Data:    payload,
	})
}

func (api *ManagementAPI) snoozeGatewayPolicyIncident(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	incidentID := strings.TrimSpace(vars["id"])
	if incidentID == "" {
		api.writeManagedError(w, managedRequiredFieldError("Incident ID is required"), http.StatusBadRequest)
		return
	}

	var request struct {
		Reviewer string `json:"reviewer"`
		Duration string `json:"duration"`
		Note     string `json:"note"`
	}
	if r.Body != nil {
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil && err != io.EOF {
			api.writeManagedError(w, managedValidationError("Invalid snooze payload", err), http.StatusBadRequest)
			return
		}
	}

	reviewer := strings.TrimSpace(request.Reviewer)
	if reviewer == "" {
		reviewer = strings.TrimSpace(r.URL.Query().Get("reviewer"))
	}
	if reviewer == "" {
		api.writeManagedError(w, managedRequiredFieldError("Reviewer is required to snooze a policy incident"), http.StatusBadRequest)
		return
	}
	durationValue := strings.TrimSpace(request.Duration)
	if durationValue == "" {
		durationValue = strings.TrimSpace(r.URL.Query().Get("duration"))
	}
	if durationValue == "" {
		api.writeManagedError(w, managedRequiredFieldError("Duration is required to snooze a policy incident"), http.StatusBadRequest)
		return
	}
	duration, err := time.ParseDuration(durationValue)
	if err != nil || duration <= 0 {
		api.writeManagedError(w, managedValidationError("Duration must be a positive Go duration such as 15m or 1h", err), http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(request.Note)
	if note == "" {
		note = strings.TrimSpace(r.URL.Query().Get("note"))
	}

	now := time.Now().UTC()
	snoozedUntil := now.Add(duration)
	var updated gatewayPolicyAlertIncidentState
	var updatedKey string
	var found bool

	api.queueDigestNotifyMu.Lock()
	for key, state := range api.policyAlertIncidentState {
		if strings.TrimSpace(state.IncidentID) != incidentID {
			continue
		}
		state.SnoozedUntil = snoozedUntil
		state.SnoozedBy = reviewer
		state.SnoozeNote = note
		api.policyAlertIncidentState[key] = state
		updated = state
		updatedKey = key
		found = true
		break
	}
	api.queueDigestNotifyMu.Unlock()

	if !found {
		api.writeManagedError(w, managedError("incident_not_found", "Policy incident not found", nil), http.StatusNotFound)
		return
	}
	incidentStatePersisted := api.saveGatewayPolicyAlertIncidentRecord(updatedKey, updated, now)

	payload := buildGatewayPolicyAlertIncidentData(updated, updated.LastCount, updated.Severity, now)
	payload["reviewer"] = reviewer
	payload["note"] = note
	payload["duration"] = duration.String()
	payload["incident_state_persisted"] = incidentStatePersisted
	incidentHistoryRecorded := api.recordGatewayPolicyIncidentHistoryFromEvent(managementWebhookEvent{
		Event:      "gateway.policy_alert_snoozed",
		OccurredAt: now,
		Data:       payload,
	}, "snoozed")
	payload["incident_history_recorded"] = incidentHistoryRecorded
	api.emitManagementEvent(managementWebhookEvent{
		Event:      "gateway.policy_alert_snoozed",
		OccurredAt: now,
		Data:       payload,
	})

	api.writeJSON(w, APIResponse{
		Success: true,
		Message: "Policy incident snoozed successfully",
		Data:    payload,
	})
}
