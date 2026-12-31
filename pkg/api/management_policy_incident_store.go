package api

import (
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/logging"
)

type gatewayPolicyAlertIncidentRecord struct {
	Version         int       `json:"version"`
	Key             string    `json:"key"`
	KeyHash         string    `json:"key_hash"`
	IncidentID      string    `json:"incident_id"`
	Severity        string    `json:"severity"`
	ServiceName     string    `json:"service_name"`
	RoutePath       string    `json:"route_path"`
	Reason          string    `json:"reason"`
	FirstSeenAt     time.Time `json:"first_seen_at"`
	LastSeenAt      time.Time `json:"last_seen_at"`
	LastCount       int       `json:"last_count"`
	AssignedAt      time.Time `json:"assigned_at,omitempty"`
	AssignedTo      string    `json:"assigned_to,omitempty"`
	AssignedBy      string    `json:"assigned_by,omitempty"`
	AssignmentNote  string    `json:"assignment_note,omitempty"`
	AcknowledgedAt  time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy  string    `json:"acknowledged_by,omitempty"`
	AcknowledgeNote string    `json:"acknowledge_note,omitempty"`
	SnoozedUntil    time.Time `json:"snoozed_until,omitempty"`
	SnoozedBy       string    `json:"snoozed_by,omitempty"`
	SnoozeNote      string    `json:"snooze_note,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type gatewayPolicyAlertIncidentPersistenceSummary struct {
	Configured                bool
	SavedCount                int
	RemovedCount              int
	FailedCount               int
	HistoryConfigured         bool
	HistoryRecordedCount      int
	HistoryPersistFailedCount int
}

func (summary gatewayPolicyAlertIncidentPersistenceSummary) persisted() bool {
	return summary.SavedCount > 0 || summary.RemovedCount > 0
}

func (api *ManagementAPI) loadGatewayPolicyAlertIncidentState() {
	if api == nil || !adminStorePersistenceConfigured(api.effectiveAdminStore(), AdminCollectionPolicyIncidents) {
		return
	}
	records, err := listAdminJSONRecordValues[gatewayPolicyAlertIncidentRecord](api.effectiveAdminStore(), AdminCollectionPolicyIncidents)
	if err != nil {
		if api.logger != nil {
			api.logger.Warn("Failed to load persisted policy incident state", logging.Error(err))
		}
		return
	}
	if len(records) == 0 {
		return
	}

	loaded := make(map[string]gatewayPolicyAlertIncidentState, len(records))
	for _, record := range records {
		state := record.toState()
		if strings.TrimSpace(state.IncidentID) == "" {
			continue
		}
		key := strings.TrimSpace(record.Key)
		if key == "" {
			key = gatewayPolicyAlertIncidentStateKey(state)
		}
		if strings.TrimSpace(record.KeyHash) != "" && record.KeyHash != policyAlertIncidentKeyHash(key) {
			continue
		}
		loaded[key] = state
	}
	if len(loaded) == 0 {
		return
	}

	api.queueDigestNotifyMu.Lock()
	for key, state := range loaded {
		api.policyAlertIncidentState[key] = state
	}
	api.queueDigestNotifyMu.Unlock()
}

func (api *ManagementAPI) policyIncidentPersistenceSummary() gatewayPolicyAlertIncidentPersistenceSummary {
	return gatewayPolicyAlertIncidentPersistenceSummary{
		Configured:        api != nil && adminStorePersistenceConfigured(api.effectiveAdminStore(), AdminCollectionPolicyIncidents),
		HistoryConfigured: api != nil && adminStorePersistenceConfigured(api.effectiveAdminStore(), AdminCollectionPolicyIncidentHistory),
	}
}

func (api *ManagementAPI) persistGatewayPolicyAlertIncidentState(previous, next map[string]gatewayPolicyAlertIncidentState, now time.Time) gatewayPolicyAlertIncidentPersistenceSummary {
	summary := api.policyIncidentPersistenceSummary()
	if !summary.Configured {
		return summary
	}
	for key, state := range next {
		if api.saveGatewayPolicyAlertIncidentRecord(key, state, now) {
			summary.SavedCount++
		} else {
			summary.FailedCount++
		}
	}
	for key := range previous {
		if _, ok := next[key]; ok {
			continue
		}
		if api.removeGatewayPolicyAlertIncidentRecord(key) {
			summary.RemovedCount++
		} else {
			summary.FailedCount++
		}
	}
	return summary
}

func (api *ManagementAPI) saveGatewayPolicyAlertIncidentRecord(key string, state gatewayPolicyAlertIncidentState, now time.Time) bool {
	if api == nil || !adminStorePersistenceConfigured(api.effectiveAdminStore(), AdminCollectionPolicyIncidents) {
		return false
	}
	key = strings.TrimSpace(key)
	if key == "" {
		key = gatewayPolicyAlertIncidentStateKey(state)
	}
	if key == "" || strings.TrimSpace(state.IncidentID) == "" {
		return false
	}
	record := gatewayPolicyAlertIncidentRecordFromState(key, state, now)
	if _, err := api.effectiveAdminStore().WriteJSONRecord(AdminCollectionPolicyIncidents, gatewayPolicyAlertIncidentRecordID(key), record); err != nil {
		if api.logger != nil {
			api.logger.Warn("Failed to persist policy incident state", logging.Error(err))
		}
		return false
	}
	return true
}

func (api *ManagementAPI) removeGatewayPolicyAlertIncidentRecord(key string) bool {
	if api == nil || !adminStorePersistenceConfigured(api.effectiveAdminStore(), AdminCollectionPolicyIncidents) {
		return false
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return false
	}
	if err := api.effectiveAdminStore().RemoveJSONRecord(AdminCollectionPolicyIncidents, gatewayPolicyAlertIncidentRecordID(key)); err != nil && !isAdminRecordNotFound(err) {
		if api.logger != nil {
			api.logger.Warn("Failed to remove resolved policy incident state", logging.Error(err))
		}
		return false
	}
	return true
}

func gatewayPolicyAlertIncidentRecordFromState(key string, state gatewayPolicyAlertIncidentState, now time.Time) gatewayPolicyAlertIncidentRecord {
	return gatewayPolicyAlertIncidentRecord{
		Version:         1,
		Key:             strings.TrimSpace(key),
		KeyHash:         policyAlertIncidentKeyHash(key),
		IncidentID:      strings.TrimSpace(state.IncidentID),
		Severity:        strings.TrimSpace(state.Severity),
		ServiceName:     strings.TrimSpace(state.ServiceName),
		RoutePath:       strings.TrimSpace(state.RoutePath),
		Reason:          strings.TrimSpace(state.Reason),
		FirstSeenAt:     state.FirstSeenAt,
		LastSeenAt:      state.LastSeenAt,
		LastCount:       state.LastCount,
		AssignedAt:      state.AssignedAt,
		AssignedTo:      strings.TrimSpace(state.AssignedTo),
		AssignedBy:      strings.TrimSpace(state.AssignedBy),
		AssignmentNote:  strings.TrimSpace(state.AssignmentNote),
		AcknowledgedAt:  state.AcknowledgedAt,
		AcknowledgedBy:  strings.TrimSpace(state.AcknowledgedBy),
		AcknowledgeNote: strings.TrimSpace(state.AcknowledgeNote),
		SnoozedUntil:    state.SnoozedUntil,
		SnoozedBy:       strings.TrimSpace(state.SnoozedBy),
		SnoozeNote:      strings.TrimSpace(state.SnoozeNote),
		UpdatedAt:       now,
	}
}

func (record gatewayPolicyAlertIncidentRecord) toState() gatewayPolicyAlertIncidentState {
	return gatewayPolicyAlertIncidentState{
		IncidentID:      strings.TrimSpace(record.IncidentID),
		Severity:        strings.TrimSpace(record.Severity),
		ServiceName:     strings.TrimSpace(record.ServiceName),
		RoutePath:       strings.TrimSpace(record.RoutePath),
		Reason:          strings.TrimSpace(record.Reason),
		FirstSeenAt:     record.FirstSeenAt,
		LastSeenAt:      record.LastSeenAt,
		LastCount:       record.LastCount,
		AssignedAt:      record.AssignedAt,
		AssignedTo:      strings.TrimSpace(record.AssignedTo),
		AssignedBy:      strings.TrimSpace(record.AssignedBy),
		AssignmentNote:  strings.TrimSpace(record.AssignmentNote),
		AcknowledgedAt:  record.AcknowledgedAt,
		AcknowledgedBy:  strings.TrimSpace(record.AcknowledgedBy),
		AcknowledgeNote: strings.TrimSpace(record.AcknowledgeNote),
		SnoozedUntil:    record.SnoozedUntil,
		SnoozedBy:       strings.TrimSpace(record.SnoozedBy),
		SnoozeNote:      strings.TrimSpace(record.SnoozeNote),
	}
}

func gatewayPolicyAlertIncidentRecordID(key string) string {
	return "policy-alert-incident-" + policyAlertIncidentKeyHash(key)
}
