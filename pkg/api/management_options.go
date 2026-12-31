package api

import (
	"os"
	"strings"
)

const managementBackgroundWorkersDisabledEnv = "IKET_MANAGEMENT_DISABLE_BACKGROUND_WORKERS"

// ManagementAPIOption customizes optional management API integrations without
// coupling community builds to enterprise-only packages.
type ManagementAPIOption func(*ManagementAPI)

// WithAdminStore replaces the default file-backed management artifact store.
// Enterprise builds can use this to bind tenant-aware, encrypted, database,
// or object-storage-backed admin persistence without changing handlers.
func WithAdminStore(store AdminStore) ManagementAPIOption {
	return func(api *ManagementAPI) {
		if store != nil {
			api.adminStore = store
		}
	}
}

// WithAPIKeyGenerator replaces the default crypto/rand API key generator.
// Enterprise builds can use this to delegate issuance to an HSM/KMS-backed
// implementation while keeping the community default secure and dependency-free.
func WithAPIKeyGenerator(generator APIKeyGenerator) ManagementAPIOption {
	return func(api *ManagementAPI) {
		if generator != nil {
			api.apiKeyGenerator = generator
		}
	}
}

// WithClientLifecycleHook registers a hook for client key lifecycle events.
// iket-enterprise can attach billing, subscription, CRM, or audit provisioning
// here without adding commercial dependencies to the community package.
func WithClientLifecycleHook(hook ClientLifecycleHook) ManagementAPIOption {
	return func(api *ManagementAPI) {
		if hook != nil {
			api.clientLifecycleHooks = append(api.clientLifecycleHooks, hook)
		}
	}
}

// WithBackgroundWorkers controls whether management API background workers are
// started by the constructor. Tests and embedded runtimes can disable them when
// they drive reconciliation explicitly.
func WithBackgroundWorkers(enabled bool) ManagementAPIOption {
	return func(api *ManagementAPI) {
		api.backgroundWorkersEnabled = enabled
	}
}

func managementBackgroundWorkersEnabledByDefault() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(managementBackgroundWorkersDisabledEnv))) {
	case "1", "true", "yes", "on":
		return false
	default:
		return true
	}
}
