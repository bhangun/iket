package metrics

import (
	"net/http"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Collector handles metrics collection for the gateway
type Collector struct {
	registry *prometheus.Registry

	// HTTP metrics
	httpRequestsTotal    *prometheus.CounterVec
	httpRequestDuration  *prometheus.HistogramVec
	httpRequestsInFlight *prometheus.GaugeVec

	// BFF metrics
	bffStepRequestsTotal *prometheus.CounterVec
	bffStepDuration      *prometheus.HistogramVec

	// Agent approval metrics
	agentApprovalSignatureChecksTotal *prometheus.CounterVec
	agentReplayChecksTotal            *prometheus.CounterVec
	agentReplayEvictionsTotal         *prometheus.CounterVec
	agentReplayEntries                *prometheus.GaugeVec
	agentReplayMaxEntries             *prometheus.GaugeVec

	// Policy incident history checkpoint metrics
	policyIncidentHistoryCheckpointPendingEvents     *prometheus.GaugeVec
	policyIncidentHistoryCheckpointLagSeconds        *prometheus.GaugeVec
	policyIncidentHistoryCheckpointAttentionRequired *prometheus.GaugeVec
	policyIncidentHistoryCheckpointStatus            *prometheus.GaugeVec
	policyIncidentHistoryCheckpointLastSeenTimestamp *prometheus.GaugeVec
	policyIncidentHistoryCheckpointLastSeenAge       *prometheus.GaugeVec
	policyIncidentHistoryCheckpointHeartbeatMissing  *prometheus.GaugeVec
	policyIncidentHistoryCheckpointHeartbeatStale    *prometheus.GaugeVec
	policyIncidentHistoryCheckpointLeaseActive       *prometheus.GaugeVec
	policyIncidentHistoryCheckpointLeaseMissing      *prometheus.GaugeVec
	policyIncidentHistoryCheckpointLeaseExpired      *prometheus.GaugeVec
	policyIncidentHistoryCheckpointLeaseRenewal      *prometheus.GaugeVec
	policyIncidentHistoryCheckpointLeaseExpiresIn    *prometheus.GaugeVec

	// Gateway metrics
	activeConnections prometheus.Gauge
	configReloads     prometheus.Counter
}

// NewCollector creates a new metrics collector
func NewCollector() *Collector {
	registry := prometheus.NewRegistry()

	collector := &Collector{
		registry: registry,
		httpRequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_http_requests_total",
				Help: "Total number of HTTP requests",
			},
			[]string{"method", "path", "status"},
		),
		httpRequestDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "gateway_http_request_duration_seconds",
				Help:    "HTTP request duration in seconds",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"method", "path"},
		),
		httpRequestsInFlight: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_http_requests_in_flight",
				Help: "Current number of HTTP requests being processed",
			},
			[]string{"method", "path"},
		),
		bffStepRequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_bff_step_requests_total",
				Help: "Total number of BFF upstream step requests",
			},
			[]string{"route", "step", "status", "required", "outcome"},
		),
		bffStepDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "gateway_bff_step_duration_seconds",
				Help:    "BFF upstream step request duration in seconds",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"route", "step", "status", "required", "outcome"},
		),
		agentApprovalSignatureChecksTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_agent_approval_signature_checks_total",
				Help: "Total number of agent approval signature-protected request evaluations",
			},
			[]string{"route", "key_id", "outcome", "reason"},
		),
		agentReplayChecksTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_agent_replay_checks_total",
				Help: "Total number of agent replay ledger checks",
			},
			[]string{"route", "kind", "outcome", "reason"},
		),
		agentReplayEvictionsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "gateway_agent_replay_evictions_total",
				Help: "Total number of agent replay ledger entries evicted before their replay window expired",
			},
			[]string{"route", "kind"},
		),
		agentReplayEntries: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_agent_replay_entries",
				Help: "Current number of agent replay ledger entries",
			},
			[]string{"route", "kind"},
		),
		agentReplayMaxEntries: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_agent_replay_max_entries",
				Help: "Configured maximum number of agent replay ledger entries",
			},
			[]string{"route", "kind"},
		),
		policyIncidentHistoryCheckpointPendingEvents: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_pending_events",
				Help: "Current number of pending policy incident history events for a checkpoint consumer",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointLagSeconds: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_lag_seconds",
				Help: "Age in seconds of the oldest pending policy incident history event for a checkpoint consumer",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointAttentionRequired: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_attention_required",
				Help: "Whether a policy incident history checkpoint consumer currently needs attention",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointStatus: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_status",
				Help: "Current status of a policy incident history checkpoint consumer, represented as a one-hot gauge by status",
			},
			[]string{"consumer", "consumer_hash", "status"},
		),
		policyIncidentHistoryCheckpointLastSeenTimestamp: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_last_seen_timestamp_seconds",
				Help: "Unix timestamp in seconds for the last heartbeat observed for a policy incident history checkpoint consumer",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointLastSeenAge: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_last_seen_age_seconds",
				Help: "Age in seconds of the last heartbeat observed for a policy incident history checkpoint consumer",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointHeartbeatMissing: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_heartbeat_missing",
				Help: "Whether a policy incident history checkpoint consumer has no recorded heartbeat",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointHeartbeatStale: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_heartbeat_stale",
				Help: "Whether a policy incident history checkpoint consumer heartbeat is older than the active heartbeat threshold",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointLeaseActive: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_lease_active",
				Help: "Whether a policy incident history checkpoint consumer currently has an active lease",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointLeaseMissing: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_lease_missing",
				Help: "Whether a policy incident history checkpoint consumer currently has no active or expired lease",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointLeaseExpired: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_lease_expired",
				Help: "Whether a policy incident history checkpoint consumer currently has an expired lease",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointLeaseRenewal: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_lease_renewal_recommended",
				Help: "Whether a policy incident history checkpoint consumer lease should be renewed within the active renewal window",
			},
			[]string{"consumer", "consumer_hash"},
		),
		policyIncidentHistoryCheckpointLeaseExpiresIn: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "gateway_policy_incident_history_checkpoint_lease_expires_in_seconds",
				Help: "Seconds until the active policy incident history checkpoint lease expires",
			},
			[]string{"consumer", "consumer_hash"},
		),
		activeConnections: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "gateway_active_connections",
				Help: "Current number of active connections",
			},
		),
		configReloads: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "gateway_config_reloads_total",
				Help: "Total number of configuration reloads",
			},
		),
	}

	// Register metrics
	registry.MustRegister(
		collector.httpRequestsTotal,
		collector.httpRequestDuration,
		collector.httpRequestsInFlight,
		collector.bffStepRequestsTotal,
		collector.bffStepDuration,
		collector.agentApprovalSignatureChecksTotal,
		collector.agentReplayChecksTotal,
		collector.agentReplayEvictionsTotal,
		collector.agentReplayEntries,
		collector.agentReplayMaxEntries,
		collector.policyIncidentHistoryCheckpointPendingEvents,
		collector.policyIncidentHistoryCheckpointLagSeconds,
		collector.policyIncidentHistoryCheckpointAttentionRequired,
		collector.policyIncidentHistoryCheckpointStatus,
		collector.policyIncidentHistoryCheckpointLastSeenTimestamp,
		collector.policyIncidentHistoryCheckpointLastSeenAge,
		collector.policyIncidentHistoryCheckpointHeartbeatMissing,
		collector.policyIncidentHistoryCheckpointHeartbeatStale,
		collector.policyIncidentHistoryCheckpointLeaseActive,
		collector.policyIncidentHistoryCheckpointLeaseMissing,
		collector.policyIncidentHistoryCheckpointLeaseExpired,
		collector.policyIncidentHistoryCheckpointLeaseRenewal,
		collector.policyIncidentHistoryCheckpointLeaseExpiresIn,
		collector.activeConnections,
		collector.configReloads,
	)

	return collector
}

// ServeHTTP implements http.Handler for metrics endpoint
func (c *Collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	promhttp.HandlerFor(c.registry, promhttp.HandlerOpts{}).ServeHTTP(w, r)
}

// RecordRequest records an HTTP request
func (c *Collector) RecordRequest(method, path string, status int, duration float64) {
	c.httpRequestsTotal.WithLabelValues(method, path, strconv.Itoa(status)).Inc()
	c.httpRequestDuration.WithLabelValues(method, path).Observe(duration)
}

// RecordBFFStep records a BFF upstream step execution.
func (c *Collector) RecordBFFStep(route, step string, status int, required bool, outcome string, duration float64) {
	if c == nil {
		return
	}
	c.bffStepRequestsTotal.WithLabelValues(route, step, strconv.Itoa(status), strconv.FormatBool(required), outcome).Inc()
	c.bffStepDuration.WithLabelValues(route, step, strconv.Itoa(status), strconv.FormatBool(required), outcome).Observe(duration)
}

// RecordAgentApprovalSignatureCheck records an agent approval signature check.
func (c *Collector) RecordAgentApprovalSignatureCheck(route, keyID, outcome, reason string) {
	if c == nil {
		return
	}
	c.agentApprovalSignatureChecksTotal.WithLabelValues(route, keyID, outcome, reason).Inc()
}

// RecordAgentReplayCheck records an agent replay ledger decision.
func (c *Collector) RecordAgentReplayCheck(route, kind, outcome, reason string) {
	if c == nil {
		return
	}
	c.agentReplayChecksTotal.WithLabelValues(route, kind, outcome, reason).Inc()
}

// RecordAgentReplayEviction records an early agent replay ledger eviction.
func (c *Collector) RecordAgentReplayEviction(route, kind string) {
	if c == nil {
		return
	}
	c.agentReplayEvictionsTotal.WithLabelValues(route, kind).Inc()
}

// SetAgentReplayLedgerState records current and maximum agent replay ledger size.
func (c *Collector) SetAgentReplayLedgerState(route, kind string, entries, maxEntries int) {
	if c == nil {
		return
	}
	c.agentReplayEntries.WithLabelValues(route, kind).Set(float64(entries))
	c.agentReplayMaxEntries.WithLabelValues(route, kind).Set(float64(maxEntries))
}

// SetPolicyIncidentHistoryCheckpointState records the current health of one durable policy incident history checkpoint.
func (c *Collector) SetPolicyIncidentHistoryCheckpointState(consumer, consumerHash, status string, pendingEvents int, lagSeconds int64, attentionRequired bool) {
	if c == nil {
		return
	}
	c.policyIncidentHistoryCheckpointPendingEvents.WithLabelValues(consumer, consumerHash).Set(float64(pendingEvents))
	c.policyIncidentHistoryCheckpointLagSeconds.WithLabelValues(consumer, consumerHash).Set(float64(lagSeconds))
	attentionValue := 0.0
	if attentionRequired {
		attentionValue = 1
	}
	c.policyIncidentHistoryCheckpointAttentionRequired.WithLabelValues(consumer, consumerHash).Set(attentionValue)

	statuses := []string{"caught_up", "pending", "stale", "cursor_missing"}
	statusSeen := false
	for _, candidate := range statuses {
		value := 0.0
		if status == candidate {
			value = 1
			statusSeen = true
		}
		c.policyIncidentHistoryCheckpointStatus.WithLabelValues(consumer, consumerHash, candidate).Set(value)
	}
	if !statusSeen && status != "" {
		c.policyIncidentHistoryCheckpointStatus.WithLabelValues(consumer, consumerHash, status).Set(1)
	}
}

// SetPolicyIncidentHistoryCheckpointHeartbeatState records heartbeat freshness for one durable policy incident history checkpoint.
func (c *Collector) SetPolicyIncidentHistoryCheckpointHeartbeatState(consumer, consumerHash string, lastSeenTimestampSeconds float64, lastSeenAgeSeconds int64, heartbeatMissing, heartbeatStale bool) {
	if c == nil {
		return
	}
	c.policyIncidentHistoryCheckpointLastSeenTimestamp.WithLabelValues(consumer, consumerHash).Set(lastSeenTimestampSeconds)
	c.policyIncidentHistoryCheckpointLastSeenAge.WithLabelValues(consumer, consumerHash).Set(float64(lastSeenAgeSeconds))
	missingValue := 0.0
	if heartbeatMissing {
		missingValue = 1
	}
	c.policyIncidentHistoryCheckpointHeartbeatMissing.WithLabelValues(consumer, consumerHash).Set(missingValue)
	staleValue := 0.0
	if heartbeatStale {
		staleValue = 1
	}
	c.policyIncidentHistoryCheckpointHeartbeatStale.WithLabelValues(consumer, consumerHash).Set(staleValue)
}

// SetPolicyIncidentHistoryCheckpointLeaseState records lease health for one durable policy incident history checkpoint.
func (c *Collector) SetPolicyIncidentHistoryCheckpointLeaseState(consumer, consumerHash string, leaseActive, leaseMissing, leaseExpired, leaseRenewalRecommended bool, leaseExpiresInSeconds int64) {
	if c == nil {
		return
	}
	activeValue := 0.0
	if leaseActive {
		activeValue = 1
	}
	missingValue := 0.0
	if leaseMissing {
		missingValue = 1
	}
	expiredValue := 0.0
	if leaseExpired {
		expiredValue = 1
	}
	renewalValue := 0.0
	if leaseRenewalRecommended {
		renewalValue = 1
	}
	expiresInValue := float64(0)
	if leaseExpiresInSeconds > 0 {
		expiresInValue = float64(leaseExpiresInSeconds)
	}
	c.policyIncidentHistoryCheckpointLeaseActive.WithLabelValues(consumer, consumerHash).Set(activeValue)
	c.policyIncidentHistoryCheckpointLeaseMissing.WithLabelValues(consumer, consumerHash).Set(missingValue)
	c.policyIncidentHistoryCheckpointLeaseExpired.WithLabelValues(consumer, consumerHash).Set(expiredValue)
	c.policyIncidentHistoryCheckpointLeaseRenewal.WithLabelValues(consumer, consumerHash).Set(renewalValue)
	c.policyIncidentHistoryCheckpointLeaseExpiresIn.WithLabelValues(consumer, consumerHash).Set(expiresInValue)
}

// ClearPolicyIncidentHistoryCheckpointState removes Prometheus labels for a deleted durable policy incident history checkpoint.
func (c *Collector) ClearPolicyIncidentHistoryCheckpointState(consumer, consumerHash string) {
	if c == nil {
		return
	}
	c.policyIncidentHistoryCheckpointPendingEvents.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointLagSeconds.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointAttentionRequired.DeleteLabelValues(consumer, consumerHash)
	for _, status := range []string{"caught_up", "pending", "stale", "cursor_missing"} {
		c.policyIncidentHistoryCheckpointStatus.DeleteLabelValues(consumer, consumerHash, status)
	}
	c.policyIncidentHistoryCheckpointLastSeenTimestamp.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointLastSeenAge.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointHeartbeatMissing.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointHeartbeatStale.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointLeaseActive.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointLeaseMissing.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointLeaseExpired.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointLeaseRenewal.DeleteLabelValues(consumer, consumerHash)
	c.policyIncidentHistoryCheckpointLeaseExpiresIn.DeleteLabelValues(consumer, consumerHash)
}

// TrackRequestInFlight tracks a request in flight
func (c *Collector) TrackRequestInFlight(method, path string, inFlight bool) {
	if inFlight {
		c.httpRequestsInFlight.WithLabelValues(method, path).Inc()
	} else {
		c.httpRequestsInFlight.WithLabelValues(method, path).Dec()
	}
}

// SetActiveConnections sets the number of active connections
func (c *Collector) SetActiveConnections(count float64) {
	c.activeConnections.Set(count)
}

// IncrementConfigReloads increments the config reload counter
func (c *Collector) IncrementConfigReloads() {
	c.configReloads.Inc()
}
