package plugin

// TypedPlugin exposes the functional category of a plugin to management
// inventory and tooling without requiring callers to know its concrete type.
type TypedPlugin interface {
	Plugin
	Type() PluginType
}

// TaggedPlugin exposes non-secret metadata used for discovery and filtering.
type TaggedPlugin interface {
	Plugin
	Tags() map[string]string
}

// HealthChecker reports whether a plugin is currently able to serve requests.
type HealthChecker interface {
	Plugin
	Health() error
}

// StatusReporter provides a concise operational status for management surfaces.
type StatusReporter interface {
	Plugin
	Status() string
}

// DiagnosticsReporter exposes structured, non-secret operational diagnostics.
type DiagnosticsReporter interface {
	Plugin
	Diagnostics() map[string]interface{}
}

// ReloadablePlugin supports reloading runtime configuration without replacing
// the registered plugin instance.
type ReloadablePlugin interface {
	Plugin
	Reload(config map[string]interface{}) error
}

// LifecyclePlugin exposes explicit startup and shutdown hooks for managed
// plugin runtimes. Implementations must make these operations safe to call
// according to their documented lifecycle contract.
type LifecyclePlugin interface {
	Plugin
	Start() error
	Stop() error
}
