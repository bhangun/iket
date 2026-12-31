package api

import (
	"sync"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/runtime"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/plugin"
	"github.com/gorilla/websocket"
)

// ManagementAPI provides REST endpoints for gateway management.
type ManagementAPI struct {
	gateway  *runtime.Gateway
	backendTelemetry BackendTelemetryProvider
	logger   *logging.Logger
	registry *plugin.Registry
	security *config.SecurityConfig
	// managementPolicies is the immutable method + route-template authorization
	// registry populated by RegisterRoutes before the server starts.
	managementPolicies map[string]string
	mu       sync.RWMutex

	upgrader websocket.Upgrader

	statusSubscribers  map[*websocket.Conn]bool
	metricsSubscribers map[*websocket.Conn]bool
	subscriberMu       sync.RWMutex

	queueDigestNotifyMu                             sync.Mutex
	lastQueueDigestNotificationAt                   map[string]time.Time
	lastQueueDigestNotificationChecksum             map[string]string
	lastProposalQueueDigestNotificationAt           map[string]time.Time
	lastProposalQueueDigestNotificationChecksum     map[string]string
	queueDigestSLABreachState                       map[string]proposalQueueSLABreachState
	slaBreachEscalationState                        map[string]proposalQueueSLABreachEscalationState
	lastPolicyAlertNotificationAt                   time.Time
	lastPolicyAlertNotificationChecksum             string
	lastLimitAlertNotificationAt                    time.Time
	lastLimitAlertNotificationChecksum              string
	lastLimitClassAlertNotificationAt               time.Time
	lastLimitClassAlertNotificationChecksum         string
	lastLimitClassSnoozeNotificationAt              time.Time
	lastLimitClassSnoozeNotificationChecksum        string
	lastPolicyIncidentAttentionNotificationAt       map[string]time.Time
	lastPolicyIncidentAttentionNotificationChecksum map[string]string
	limitClassSnoozeStageState                      map[string]gatewayLimitClassSnoozeStateSnapshot
	policyAlertIncidentState                        map[string]gatewayPolicyAlertIncidentState
	limitAlertIncidentState                         map[string]gatewayLimitAlertIncidentState
	limitClassAlertIncidentState                    map[string]gatewayLimitClassAlertIncidentState
	adminStore                                      AdminStore
	apiKeyGenerator                                 APIKeyGenerator
	clientLifecycleHooks                            []ClientLifecycleHook
	backgroundWorkersEnabled                        bool
	lastReload                                      time.Time
	startedAt                                       time.Time
}

// NewManagementAPI creates a new management API instance.
func NewManagementAPI(gateway *runtime.Gateway, logger *logging.Logger, registry *plugin.Registry) *ManagementAPI {
	api := &ManagementAPI{
		gateway:                                         gateway,
		backendTelemetry:                                gateway,
		logger:                                          logger,
		registry:                                        registry,
		startedAt:                                       time.Now(),
		lastReload:                                      time.Now(),
		upgrader:                                        websocket.Upgrader{},
		statusSubscribers:                               make(map[*websocket.Conn]bool),
		metricsSubscribers:                              make(map[*websocket.Conn]bool),
		lastQueueDigestNotificationAt:                   make(map[string]time.Time),
		lastQueueDigestNotificationChecksum:             make(map[string]string),
		lastProposalQueueDigestNotificationAt:           make(map[string]time.Time),
		lastProposalQueueDigestNotificationChecksum:     make(map[string]string),
		queueDigestSLABreachState:                       make(map[string]proposalQueueSLABreachState),
		slaBreachEscalationState:                        make(map[string]proposalQueueSLABreachEscalationState),
		lastPolicyIncidentAttentionNotificationAt:       make(map[string]time.Time),
		lastPolicyIncidentAttentionNotificationChecksum: make(map[string]string),
		limitClassSnoozeStageState:                      make(map[string]gatewayLimitClassSnoozeStateSnapshot),
		policyAlertIncidentState:                        make(map[string]gatewayPolicyAlertIncidentState),
		limitAlertIncidentState:                         make(map[string]gatewayLimitAlertIncidentState),
		limitClassAlertIncidentState:                    make(map[string]gatewayLimitClassAlertIncidentState),
		adminStore:                                      FileAdminStore{},
		apiKeyGenerator:                                 CryptoRandAPIKeyGenerator{},
		clientLifecycleHooks:                            []ClientLifecycleHook{noopClientLifecycleHook{}},
		backgroundWorkersEnabled:                        managementBackgroundWorkersEnabledByDefault(),
	}
	api.loadGatewayPolicyAlertIncidentState()

	if api.backgroundWorkersEnabled {
		api.startBackgroundWorkers()
	}

	return api
}

func (api *ManagementAPI) startBackgroundWorkers() {
	go api.broadcastStatusUpdates()
	go api.broadcastMetricsUpdates()
	go api.autoNotifyProposalQueueDigestNotifications()
	go api.autoReconcileCanaries()
	go api.autoNotifyProposalQueueDigests()
	go api.autoNotifyGatewayPolicyAlerts()
	go api.autoNotifyGatewayLimitClassSnoozes()
}
