package api

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/provider"
	gatewayruntime "github.com/bhangun/iket/pkg/core/runtime"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/plugin"
)

type managementTestConfigProvider struct {
	snapshot *provider.ConfigSnapshot
}

func (p *managementTestConfigProvider) Name() string { return "management-test" }
func (p *managementTestConfigProvider) Role() provider.ProviderRole { return provider.RoleBootstrap }
func (p *managementTestConfigProvider) Load(context.Context) (*provider.ConfigSnapshot, error) {
	return p.snapshot, nil
}
func (p *managementTestConfigProvider) Watch(context.Context, func(*provider.ConfigSnapshot) error) error {
	return nil
}
func (p *managementTestConfigProvider) Close() error { return nil }

// newRuntimeManagementTestGateway builds the phase-based runtime used by the
// management API. The fixture avoids coupling API tests to the retired
// core/gateway constructor.
func newRuntimeManagementTestGateway(t *testing.T, cfg *config.Config) *gatewayruntime.Gateway {
	t.Helper()
	gateway, err := newRuntimeManagementTestGatewayWithError(cfg, logging.NewLogger(false))
	if err != nil {
		t.Fatalf("create runtime management test gateway: %v", err)
	}
	return gateway
}

// newRuntimeManagementTestGatewayWithError supports tests that already use
// explicit error handling while keeping construction on the phase-based
// runtime and avoiding the retired core/gateway constructor.
func newRuntimeManagementTestGatewayWithError(cfg *config.Config, logger *logging.Logger) (*gatewayruntime.Gateway, error) {
	if cfg == nil {
		return nil, fmt.Errorf("management test config is required")
	}
	if logger == nil {
		logger = logging.NewLogger(false)
	}

	services := cfg.Services
	if len(services) == 0 {
		services = []config.ServiceConfig{{Services: []config.Service{}}}
	}
	snapshot := &provider.ConfigSnapshot{
		Version: "management-test", Timestamp: time.Now().Unix(),
		Source: "management-test", Role: provider.RoleBootstrap,
		Services: services, Plugins: cfg.Plugins, Security: cfg.Security,
		Server: cfg.Server,
	}

	manager := provider.NewConfigManager(logger, nil)
	if err := manager.RegisterProvider(&managementTestConfigProvider{snapshot: snapshot}); err != nil {
		return nil, fmt.Errorf("register management test config provider: %w", err)
	}
	gateway, err := gatewayruntime.NewGateway(gatewayruntime.Dependencies{
		ConfigManager: manager, Logger: logger, Registry: plugin.NewRegistry(logger),
	}, "test")
	if err != nil {
		return nil, fmt.Errorf("create runtime management test gateway: %w", err)
	}
	return gateway, nil
}
