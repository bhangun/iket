package plugin

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
)

type registryPhaseTestPlugin struct { name string }

func (p *registryPhaseTestPlugin) Name() string { return p.name }
func (p *registryPhaseTestPlugin) Phase() engine.Phase { return engine.PhaseAuth }
func (p *registryPhaseTestPlugin) Priority() int { return 0 }
func (p *registryPhaseTestPlugin) Execute(*engine.ExecutionContext) error { return nil }
func (p *registryPhaseTestPlugin) OnFailure() engine.FailureMode { return engine.FailureModeDeny }
func (p *registryPhaseTestPlugin) Initialize(map[string]interface{}) error { return nil }
func (p *registryPhaseTestPlugin) Timeout() time.Duration { return 0 }

func newRegistryTestRegistry() *Registry {
	return NewRegistry(logging.NewLoggerFromEnv())
}

func TestRegistryRegisterAndGet(t *testing.T) {
	registry := newRegistryTestRegistry()
	plugin := &registryPhaseTestPlugin{name: "auth"}
	if err := registry.Register(plugin); err != nil { t.Fatalf("register: %v", err) }
	if err := registry.Register(plugin); err == nil { t.Fatal("expected duplicate registration to fail") }
	got, err := registry.Get("auth")
	if err != nil { t.Fatalf("get registered plugin: %v", err) }
	if got.Name() != "auth" { t.Fatalf("got plugin %q", got.Name()) }
}

func TestRegistryRegisterRejectsNilAndEmptyName(t *testing.T) {
	registry := newRegistryTestRegistry()
	if err := registry.Register(nil); err == nil { t.Fatal("expected nil plugin to be rejected") }
	if err := registry.Register(&registryPhaseTestPlugin{}); err == nil { t.Fatal("expected empty plugin name to be rejected") }
}

func TestRegistryFactoryCreatesPlugin(t *testing.T) {
	registry := newRegistryTestRegistry()
	if err := registry.RegisterFactory("lazy", func(_ *logging.Logger, _ map[string]interface{}) (engine.PhasePlugin, error) {
		return &registryPhaseTestPlugin{name: "lazy"}, nil
	}); err != nil { t.Fatalf("register factory: %v", err) }
	got, err := registry.Get("lazy")
	if err != nil { t.Fatalf("get factory plugin: %v", err) }
	if got.Name() != "lazy" { t.Fatalf("got plugin %q", got.Name()) }
	gotAgain, err := registry.Get("lazy")
	if err != nil { t.Fatalf("get cached plugin: %v", err) }
	if gotAgain != got { t.Fatal("expected factory result to be cached") }
}

func TestRegistryGetUnknownPlugin(t *testing.T) {
	registry := newRegistryTestRegistry()
	if _, err := registry.Get("missing"); err == nil { t.Fatal("expected unknown plugin error") }
}

func TestRegistryListIncludesFactoriesAndRegisteredInstancesInStableOrder(t *testing.T) {
	registry := newRegistryTestRegistry()
	if err := registry.RegisterFactory("factory-plugin", func(_ *logging.Logger, _ map[string]interface{}) (engine.PhasePlugin, error) {
		return &registryPhaseTestPlugin{name: "factory-plugin"}, nil
	}); err != nil {
		t.Fatalf("register factory: %v", err)
	}
	if err := registry.Register(&registryPhaseTestPlugin{name: "instance-plugin"}); err != nil {
		t.Fatalf("register instance: %v", err)
	}

	want := []string{"factory-plugin", "instance-plugin"}
	if got := registry.List(); !reflect.DeepEqual(got, want) {
		t.Fatalf("List() = %v, want %v", got, want)
	}
}

func TestRegistryListDeduplicatesFactoryAndInstanceNames(t *testing.T) {
	registry := newRegistryTestRegistry()
	if err := registry.RegisterFactory("shared-plugin", func(_ *logging.Logger, _ map[string]interface{}) (engine.PhasePlugin, error) {
		return &registryPhaseTestPlugin{name: "shared-plugin"}, nil
	}); err != nil {
		t.Fatalf("register factory: %v", err)
	}
	if err := registry.Register(&registryPhaseTestPlugin{name: "shared-plugin"}); err != nil {
		t.Fatalf("register instance with shared name: %v", err)
	}

	want := []string{"shared-plugin"}
	if got := registry.List(); !reflect.DeepEqual(got, want) {
		t.Fatalf("List() = %v, want %v", got, want)
	}
}


type closeableRegistryPhaseTestPlugin struct {
	registryPhaseTestPlugin
	closeCalls int
	closeErr error
}

func (p *closeableRegistryPhaseTestPlugin) Close() error {
	p.closeCalls++
	return p.closeErr
}

func TestRegistryCloseAllClosesInstancesOnceAndRejectsNewPlugins(t *testing.T) {
	registry := newRegistryTestRegistry()
	closable := &closeableRegistryPhaseTestPlugin{registryPhaseTestPlugin: registryPhaseTestPlugin{name: "upstream"}}
	if err := registry.Register(closable); err != nil {
		t.Fatalf("register closeable plugin: %v", err)
	}
	if err := registry.CloseAll(); err != nil {
		t.Fatalf("close registry: %v", err)
	}
	if closable.closeCalls != 1 {
		t.Fatalf("Close calls = %d, want 1", closable.closeCalls)
	}
	if !registry.Closed() {
		t.Fatal("registry should be closed")
	}
	if err := registry.CloseAll(); err != nil {
		t.Fatalf("second close should be idempotent: %v", err)
	}
	if closable.closeCalls != 1 {
		t.Fatalf("Close calls after second close = %d, want 1", closable.closeCalls)
	}
	if _, err := registry.Get("upstream"); err == nil {
		t.Fatal("Get should reject after registry shutdown")
	}
	if err := registry.Register(&registryPhaseTestPlugin{name: "late"}); err == nil {
		t.Fatal("Register should reject after registry shutdown")
	}
	if err := registry.RegisterFactory("late", func(_ *logging.Logger, _ map[string]interface{}) (engine.PhasePlugin, error) {
		return &registryPhaseTestPlugin{name: "late"}, nil
	}); err == nil {
		t.Fatal("RegisterFactory should reject after registry shutdown")
	}
}

func TestRegistryCloseAllAggregatesPluginErrors(t *testing.T) {
	registry := newRegistryTestRegistry()
	closable := &closeableRegistryPhaseTestPlugin{
		registryPhaseTestPlugin: registryPhaseTestPlugin{name: "broken"},
		closeErr: fmt.Errorf("close failed"),
	}
	if err := registry.Register(closable); err != nil {
		t.Fatalf("register closeable plugin: %v", err)
	}
	if err := registry.CloseAll(); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("expected named close error, got %v", err)
	}
}
