package gateway

import (
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/metrics"
	"github.com/bhangun/iket/pkg/plugin"
	"github.com/bhangun/iket/pkg/core/telemetry"

	"github.com/gorilla/mux"
)

// Gateway represents the main API gateway instance.
type Gateway struct {
	config         *config.Config
	configProvider config.Provider
	router         *mux.Router
	metrics        *metrics.Collector
	logger         *logging.Logger
	server         *http.Server
	tlsServer      *http.Server
	http3Server    http3Transport
	trustedProxyNetworks []*net.IPNet

	mu       sync.RWMutex
	shutdown chan struct{}

	geoIPMu       sync.RWMutex
	geoIPResolver *geoIPResolver

	backendStateMu sync.RWMutex
	backendState   map[string]backendRuntimeState

	bffCacheMu sync.RWMutex
	bffCache   map[string]bffCacheEntry

	bffCoalesceMu sync.Mutex
	bffCoalesce   map[string]*bffCoalescedCall

	rateLimitStateMu sync.Mutex
	rateLimitState   map[string]*routeRateLimitBucket

	concurrencyStateMu sync.Mutex
	concurrencyState   map[string]*routeConcurrencyBucket

	agentActionStateMu sync.Mutex
	agentActionState   map[string]time.Time

	agentApprovalStateMu sync.Mutex
	agentApprovalState   map[string]time.Time

	limitHitStateMu sync.RWMutex
	limitHitState   routeLimitHitRuntimeState

	policyStateMu sync.RWMutex
	policyState   policyHitRuntimeState

	jwksCacheMu sync.RWMutex
	jwksCache   map[string]jwksCacheEntry

	oidcDiscoveryCacheMu sync.RWMutex
	oidcDiscoveryCache   map[string]oidcDiscoveryCacheEntry

	introspectionCacheMu sync.RWMutex
	introspectionCache   map[string]oauth2IntrospectionCacheEntry

	version        string
	pluginRegistry *plugin.Registry
	telemetry      *telemetry.Recorder
}

// Dependencies contains all the dependencies required to create a Gateway.
type Dependencies struct {
	Config         *config.Config
	ConfigProvider config.Provider
	Logger         *logging.Logger
	Metrics        *metrics.Collector
	Registry       *plugin.Registry
}

// NewGateway creates a new Gateway instance with the provided dependencies.
func NewGateway(deps Dependencies, version string) (*Gateway, error) {
	if deps.Config == nil {
		return nil, errors.NewConfigError("config is required", nil)
	}
	if deps.Logger == nil {
		return nil, errors.NewConfigError("logger is required", nil)
	}
	if err := deps.Config.Validate(); err != nil {
		return nil, errors.NewConfigError("invalid configuration", err)
	}

	trustedProxyNetworks, err := parseTrustedProxyCIDRs(deps.Config.Security.TrustedProxyCIDRs)
	if err != nil { return nil, errors.NewConfigError("invalid trusted proxy configuration", err) }

	gateway := &Gateway{
		config:               deps.Config,
		trustedProxyNetworks: trustedProxyNetworks,
		configProvider:       deps.ConfigProvider,
		router:               mux.NewRouter(),
		metrics:              deps.Metrics,
		logger:               deps.Logger,
		shutdown:             make(chan struct{}),
		backendState:         make(map[string]backendRuntimeState),
		bffCache:             make(map[string]bffCacheEntry),
		bffCoalesce:          make(map[string]*bffCoalescedCall),
		rateLimitState:       make(map[string]*routeRateLimitBucket),
		concurrencyState:     make(map[string]*routeConcurrencyBucket),
		agentActionState:     make(map[string]time.Time),
		agentApprovalState:   make(map[string]time.Time),
		limitHitState: routeLimitHitRuntimeState{
			ByType:  make(map[string]int),
			ByRoute: make(map[string]routeLimitHitRouteRuntimeEntry),
		},
		policyState: policyHitRuntimeState{
			ByReason: make(map[string]int),
			ByRoute:  make(map[string]policyHitRouteRuntimeState),
		},
		jwksCache:          make(map[string]jwksCacheEntry),
		oidcDiscoveryCache: make(map[string]oidcDiscoveryCacheEntry),
		introspectionCache: make(map[string]oauth2IntrospectionCacheEntry),
		version:            version,
		pluginRegistry:     deps.Registry,
		telemetry:          telemetry.NewRecorder(0),
	}
	if gateway.pluginRegistry == nil {
		gateway.pluginRegistry = plugin.NewRegistry(gateway.logger)
	}
	geoIPResolver, err := newGeoIPResolver(deps.Config, gateway.pluginRegistry)
	if err != nil {
		return nil, errors.NewConfigError("failed to initialize geoip resolver", err)
	}
	gateway.geoIPResolver = geoIPResolver

	return gateway, nil
}

// Initialize performs setup after external handlers have been registered.
func (g *Gateway) Initialize() error {
	if err := g.setupRoutes(); err != nil {
		return errors.NewConfigError("failed to setup routes", err)
	}
	if err := g.setupMiddleware(); err != nil {
		return errors.NewConfigError("failed to setup middleware", err)
	}
	if err := g.loadPlugins(); err != nil {
		return errors.NewConfigError("failed to load plugins", err)
	}
	g.pluginRegistry.WireClientUsageObservers()

	go g.activeBackendProbeLoop()

	g.logger.Info("Gateway initialized successfully")
	return nil
}

func (g *Gateway) Version() string {
	return g.version
}
