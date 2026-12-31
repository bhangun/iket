package upstream

import (
	"fmt"

	"github.com/bhangun/iket/pkg/core/backendpool"
)

// ReconcileBackendHealth replaces both the complete circuit membership set
// and the active-probe registration set before a compiled config is published.
// The circuit registry tracks every backend; the probe checker filters to
// backends that explicitly configure HealthCheck.
func (p *UpstreamProxyPlugin) ReconcileBackendHealth(backends []backendpool.Backend) error {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	checker := p.activeHealth
	circuits := p.backendHealth
	outliers := p.backendOutliers
	p.mu.RUnlock()

	if circuits == nil {
		return fmt.Errorf("backend circuit registry is not initialized")
	}
	if err := circuits.ValidateReconcile(backends); err != nil {
		return err
	}
	if outliers == nil { return fmt.Errorf("backend outlier registry is not initialized") }
	if err := outliers.ValidateReconcile(backends); err != nil { return err }
	if checker != nil {
		if err := checker.Reconcile(backends); err != nil {
			return err
		}
	}
	if err := circuits.Reconcile(backends); err != nil { return err }
	return outliers.Reconcile(backends)
}
