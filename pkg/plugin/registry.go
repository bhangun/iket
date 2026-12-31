package plugin

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/plugin/builtin/auth"
	"github.com/bhangun/iket/pkg/plugin/builtin/policy"
	"github.com/bhangun/iket/pkg/plugin/builtin/traffic"
	"github.com/bhangun/iket/pkg/plugin/builtin/transform"
	"github.com/bhangun/iket/pkg/plugin/builtin/upstream"
	"github.com/bhangun/iket/pkg/plugin/builtin/validation"
	"github.com/bhangun/iket/plugins/graphql"
	"github.com/bhangun/iket/plugins/metrics"
	"github.com/bhangun/iket/plugins/openapi"
)

// Factory creates a plugin instance from configuration
type Factory func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error)

// Registry manages plugin factories and instances
type Registry struct {
	factories map[string]Factory
	plugins                 map[string]engine.PhasePlugin
	clientUsageObserverWires map[string]map[string]struct{}
	logger                  *logging.Logger
	closed                  bool
	closeDone               chan struct{}
	closeErr                error
	mu        sync.RWMutex
}

// NewRegistry creates a new plugin registry
func NewRegistry(logger *logging.Logger) *Registry {
	return &Registry{
		factories: make(map[string]Factory),
		plugins:   make(map[string]engine.PhasePlugin),
		logger:    logger,
	}
}

// RegisterFactory registers a plugin factory
func (r *Registry) RegisterFactory(name string, factory Factory) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return fmt.Errorf("plugin registry is closed")
	}
	if _, exists := r.factories[name]; exists {
		return fmt.Errorf("factory already registered: %s", name)
	}

	r.factories[name] = factory

	r.logger.Debug("Plugin factory registered",
		logging.String("plugin", name),
	)

	return nil
}

// Get retrieves or creates a plugin instance
func (r *Registry) Get(name string) (engine.PhasePlugin, error) {
	r.mu.RLock()
	if r.closed {
		r.mu.RUnlock()
		return nil, fmt.Errorf("plugin registry is closed")
	}

	// Check if plugin already exists
	if plugin, exists := r.plugins[name]; exists {
		r.mu.RUnlock()
		return plugin, nil
	}

	// Check if factory exists
	factory, exists := r.factories[name]
	r.mu.RUnlock()

	if !exists {
		return nil, fmt.Errorf("plugin not found: %s", name)
	}

	// Create plugin instance
	r.mu.Lock()
	defer r.mu.Unlock()

	// Double-check lifecycle and cache after acquiring write lock.
	if r.closed {
		return nil, fmt.Errorf("plugin registry is closed")
	}
	if plugin, exists := r.plugins[name]; exists {
		return plugin, nil
	}

	// Create new instance
	// Note: config usually comes from higher level, passing empty here for factory registration check
	// The actual initialization happens via InitializePlugin
	plugin, err := factory(r.logger, make(map[string]interface{}))
	if err != nil {
		return nil, fmt.Errorf("failed to create plugin %s: %w", name, err)
	}

	r.plugins[name] = plugin

	r.logger.Info("Plugin instance created",
		logging.String("plugin", name),
	)

	return plugin, nil
}

// CloseAll closes every instantiated plugin that implements Close() error.
// The registry becomes terminally closed before callbacks run, preventing new
// instances from racing with shutdown. Concurrent callers wait for the same
// cleanup operation and receive the same aggregated error.
func (r *Registry) CloseAll() error {
	if r == nil {
		return nil
	}

	r.mu.Lock()
	if r.closed {
		done := r.closeDone
		r.mu.Unlock()
		if done != nil {
			<-done
		}
		r.mu.RLock()
		err := r.closeErr
		r.mu.RUnlock()
		return err
	}
	r.closed = true
	r.closeDone = make(chan struct{})
	done := r.closeDone
	names := make([]string, 0, len(r.plugins))
	for name := range r.plugins {
		names = append(names, name)
	}
	sort.Strings(names)
	instances := make([]engine.PhasePlugin, 0, len(names))
	for _, name := range names {
		instances = append(instances, r.plugins[name])
	}
	r.mu.Unlock()

	var closeErrors []error
	for i, instance := range instances {
		closer, ok := instance.(interface{ Close() error })
		if !ok || closer == nil {
			continue
		}
		if err := closer.Close(); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("close plugin %q: %w", names[i], err))
		}
	}
	closeErr := errors.Join(closeErrors...)

	r.mu.Lock()
	r.closeErr = closeErr
	close(done)
	r.mu.Unlock()
	return closeErr
}

// Closed reports whether the registry has entered its terminal shutdown state.
func (r *Registry) Closed() bool {
	if r == nil {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.closed
}

// GetIfExists returns an already-created plugin instance without invoking its factory.
// It is intended for observation and shutdown paths where reading state must
// never create or initialize a new plugin as a side effect.
func (r *Registry) GetIfExists(name string) (engine.PhasePlugin, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	instance, ok := r.plugins[name]
	return instance, ok
}

// List returns the names of all registered plugin factories and instances.
//
// Names are deduplicated and sorted so management responses and callers that
// expose the inventory have deterministic output. Directly registered
// instances are included even when they do not have a factory.
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	seen := make(map[string]struct{}, len(r.factories)+len(r.plugins))
	for name := range r.factories {
		seen[name] = struct{}{}
	}
	for name := range r.plugins {
		seen[name] = struct{}{}
	}

	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// InitializePlugin initializes a plugin with configuration
func (r *Registry) InitializePlugin(name string, config map[string]interface{}) error {
	plugin, err := r.Get(name)
	if err != nil {
		return err
	}

	if initializable, ok := plugin.(interface {
		Initialize(map[string]interface{}) error
	}); ok {
		return initializable.Initialize(config)
	}

	return nil
}

// RegisterAllBuiltins registers all built-in plugins
func (r *Registry) RegisterAllBuiltins() error {
	// JWT Authentication
	if err := r.RegisterFactory("jwt", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := auth.NewJWTPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// Rate Limiting
	if err := r.RegisterFactory("rate_limit", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := traffic.NewRateLimitPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// OPA Policy
	if err := r.RegisterFactory("opa_policy", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := policy.NewOPAPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// Circuit Breaker
	if err := r.RegisterFactory("circuit_breaker", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := traffic.NewCircuitBreakerPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// Upstream Proxy
	if err := r.RegisterFactory("upstream_proxy", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := upstream.NewUpstreamProxyPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// IP Whitelist
	if err := r.RegisterFactory("ip_whitelist", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := traffic.NewIPWhitelistPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// CORS
	if err := r.RegisterFactory("cors", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := transform.NewCORSPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// Validation
	if err := r.RegisterFactory("validation", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := validation.NewValidationPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// Metrics
	if err := r.RegisterFactory("prometheus", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := metrics.NewPrometheusPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// OpenAPI
	if err := r.RegisterFactory("openapi", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := openapi.NewOpenAPIPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// mTLS
	if err := r.RegisterFactory("mtls", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := auth.NewMTLSPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// OAuth2
	if err := r.RegisterFactory("oauth2", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := auth.NewOAuth2Plugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// TLS
	if err := r.RegisterFactory("tls", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := auth.NewTLSPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// WebSocket
	if err := r.RegisterFactory("websocket", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := upstream.NewWebSocketPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	// GraphQL
	if err := r.RegisterFactory("graphql", func(logger *logging.Logger, config map[string]interface{}) (engine.PhasePlugin, error) {
		plugin := graphql.NewGraphQLPlugin(logger)
		if err := plugin.Initialize(config); err != nil {
			return nil, err
		}
		return plugin, nil
	}); err != nil {
		return err
	}

	r.logger.Info("All built-in plugins registered")

	return nil
}

// Global registry instance (optional convenience)
var DefaultRegistry *Registry

// InitializeDefaultRegistry creates and initializes the default registry
func InitializeDefaultRegistry(logger *logging.Logger) error {
	DefaultRegistry = NewRegistry(logger)
	return DefaultRegistry.RegisterAllBuiltins()
}

// Register adds an already constructed phase plugin to the registry.
func (r *Registry) Register(p engine.PhasePlugin) error {
	if p == nil { return fmt.Errorf("plugin is nil") }
	name := p.Name()
	if name == "" { return fmt.Errorf("plugin name is empty") }
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed { return fmt.Errorf("plugin registry is closed") }
	if _, exists := r.plugins[name]; exists { return fmt.Errorf("plugin already registered: %s", name) }
	r.plugins[name] = p
	return nil
}
