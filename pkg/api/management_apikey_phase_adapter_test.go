package api

import (
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/plugin/apikey"
)

// managementAPIKeyPhasePlugin adapts the legacy HTTP middleware API-key plugin
// to the phase-based registry contract for management API tests. The middleware
// behavior remains owned by APIKeyPlugin; Execute is intentionally inert because
// these tests exercise the middleware directly rather than the proxy pipeline.
type managementAPIKeyPhasePlugin struct {
	*apikey.APIKeyPlugin
}

func (p *managementAPIKeyPhasePlugin) Phase() engine.Phase {
	return engine.PhaseAuth
}

func (p *managementAPIKeyPhasePlugin) Priority() int {
	return 0
}

func (p *managementAPIKeyPhasePlugin) Execute(*engine.ExecutionContext) error {
	return nil
}

func (p *managementAPIKeyPhasePlugin) OnFailure() engine.FailureMode {
	return engine.FailureModeDeny
}

func (p *managementAPIKeyPhasePlugin) Timeout() time.Duration {
	return time.Second
}
