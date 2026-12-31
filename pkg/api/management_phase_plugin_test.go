package api

import (
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/plugin"
)

// managementTestPhasePlugin adapts focused management-test doubles to the
// phase-based plugin contract without adding production-only compatibility
// shims to the plugin registry.
type managementTestPhasePlugin struct {
	plugin.Plugin
}

func (p *managementTestPhasePlugin) Phase() engine.Phase { return engine.PhaseAuth }
func (p *managementTestPhasePlugin) Priority() int { return 0 }
func (p *managementTestPhasePlugin) Execute(*engine.ExecutionContext) error { return nil }
func (p *managementTestPhasePlugin) OnFailure() engine.FailureMode { return engine.FailureModeFailOpen }
func (p *managementTestPhasePlugin) Timeout() time.Duration { return time.Second }

func (p *managementTestPhasePlugin) Diagnostics() map[string]interface{} {
	if diagnostics, ok := p.Plugin.(interface{ Diagnostics() map[string]interface{} }); ok {
		return diagnostics.Diagnostics()
	}
	return nil
}

func asManagementTestPhasePlugin(p plugin.Plugin) engine.PhasePlugin {
	return &managementTestPhasePlugin{Plugin: p}
}
