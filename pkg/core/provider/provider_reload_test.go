package provider

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
)

type reloadTestProvider struct {
	snapshot *ConfigSnapshot
}

func (p *reloadTestProvider) Name() string { return "runtime-test" }
func (p *reloadTestProvider) Role() ProviderRole { return RoleRuntime }
func (p *reloadTestProvider) Load(context.Context) (*ConfigSnapshot, error) { return p.snapshot, nil }
func (p *reloadTestProvider) Watch(context.Context, func(*ConfigSnapshot) error) error { return nil }
func (p *reloadTestProvider) Close() error { return nil }

func newReloadTestSnapshot(version string) *ConfigSnapshot {
	return &ConfigSnapshot{
		Version: version,
		Source:  "test",
		Role:    RoleRuntime,
		Services: []config.ServiceConfig{{Services: []config.Service{}}},
	}
}

func newReloadTestManager(t *testing.T, snapshot *ConfigSnapshot) *ConfigManager {
	t.Helper()
	manager := NewConfigManager(logging.NewLoggerFromEnv(), nil)
	if err := manager.RegisterProvider(&reloadTestProvider{snapshot: snapshot}); err != nil {
		t.Fatalf("register provider: %v", err)
	}
	return manager
}

func TestHandleChangeDoesNotPublishRejectedSnapshot(t *testing.T) {
	initial := newReloadTestSnapshot("initial")
	candidate := newReloadTestSnapshot("candidate")
	manager := newReloadTestManager(t, candidate)
	manager.SetCurrent(initial)
	manager.OnChange(func(*ConfigSnapshot) error {
		return errors.New("runtime compilation rejected candidate")
	})

	if err := manager.handleChange(context.Background(), candidate); err == nil {
		t.Fatal("expected rejected candidate to return an error")
	}
	if got := manager.Current(); got != initial {
		t.Fatalf("rejected candidate replaced active snapshot: got %p, want %p", got, initial)
	}
}

func TestHandleChangePublishesOnlyAfterConsumersAccept(t *testing.T) {
	initial := newReloadTestSnapshot("initial")
	candidate := newReloadTestSnapshot("candidate")
	manager := newReloadTestManager(t, candidate)
	manager.SetCurrent(initial)

	manager.OnChange(func(snapshot *ConfigSnapshot) error {
		if got := manager.Current(); got != initial {
			t.Fatalf("candidate was published before consumer acceptance: got %q", got.Version)
		}
		if snapshot.Version != candidate.Version {
			t.Fatalf("handler received version %q, want %q", snapshot.Version, candidate.Version)
		}
		return nil
	})

	if err := manager.handleChange(context.Background(), candidate); err != nil {
		t.Fatalf("handle change: %v", err)
	}
	if got := manager.Current(); got == nil || got.Version != candidate.Version {
		t.Fatalf("accepted candidate was not published: got %#v", got)
	}
}

func TestApplySnapshotSerializesConcurrentApplications(t *testing.T) {
	manager := NewConfigManager(logging.NewLoggerFromEnv(), nil)
	var active int32
	var maximum int32
	manager.OnChange(func(*ConfigSnapshot) error {
		now := atomic.AddInt32(&active, 1)
		for {
			old := atomic.LoadInt32(&maximum)
			if now <= old || atomic.CompareAndSwapInt32(&maximum, old, now) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		atomic.AddInt32(&active, -1)
		return nil
	})

	snapshots := []*ConfigSnapshot{
		newReloadTestSnapshot("one"),
		newReloadTestSnapshot("two"),
	}
	var wg sync.WaitGroup
	for _, snapshot := range snapshots {
		wg.Add(1)
		go func(snapshot *ConfigSnapshot) {
			defer wg.Done()
			if err := manager.ApplySnapshot(context.Background(), snapshot); err != nil {
				t.Errorf("apply snapshot %q: %v", snapshot.Version, err)
			}
		}(snapshot)
	}
	wg.Wait()

	if got := atomic.LoadInt32(&maximum); got != 1 {
		t.Fatalf("expected serialized handlers, maximum concurrent handlers was %d", got)
	}
}
