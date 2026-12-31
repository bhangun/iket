package geoipmmdb

import (
	"strings"
	"testing"
)

func TestInitializeMissingDatabasePathReturnsErrorWhenEnabled(t *testing.T) {
	p := New()
	err := p.Initialize(map[string]interface{}{
		"enabled": true,
	})
	if err == nil || !strings.Contains(err.Error(), "databasePath") {
		t.Fatalf("expected missing database path error, got %v", err)
	}
}

func TestInitializeEmptyConfigIsNoop(t *testing.T) {
	p := New()
	if err := p.Initialize(nil); err != nil {
		t.Fatalf("expected empty config to be a no-op, got %v", err)
	}
	if status := p.Status(); status != "disabled" {
		t.Fatalf("expected disabled status, got %q", status)
	}
}

func TestInitializeBadPathDoesNotDisableExistingInstance(t *testing.T) {
	p := New()
	p.enabled = true
	p.databasePath = "/opt/iket/geoip/current.mmdb"

	err := p.Initialize(map[string]interface{}{
		"enabled":      true,
		"databasePath": "/path/that/does/not/exist.mmdb",
	})
	if err == nil {
		t.Fatal("expected bad database path error")
	}
	if status := p.Status(); status != "enabled" {
		t.Fatalf("expected existing enabled state to be preserved, got %q", status)
	}
	diagnostics := p.Diagnostics()
	if diagnostics["databasePath"] != "/opt/iket/geoip/current.mmdb" {
		t.Fatalf("expected existing database path to be preserved, got %#v", diagnostics["databasePath"])
	}
}
