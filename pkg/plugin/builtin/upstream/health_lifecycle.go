package upstream

import "github.com/bhangun/iket/pkg/core/backendpool"

// ReconcileBackendHealth replaces the active health-check registration set.
// It is called by the runtime before publishing a compiled configuration.
func (p *UpstreamProxyPlugin) ReconcileBackendHealth(backends []backendpool.Backend) error {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	checker := p.activeHealth
	p.mu.RUnlock()
	if checker == nil {
		return nil
	}
	return checker.Reconcile(backends)
}
