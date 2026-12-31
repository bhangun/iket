package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestInferMigrationResolutionMode(t *testing.T) {
	tests := []struct {
		name string
		opts runCommandOptions
		want string
	}{
		{
			name: "config defaults",
			opts: runCommandOptions{},
			want: "config-defaults",
		},
		{
			name: "explicit database flags",
			opts: runCommandOptions{UseDatabase: true, DatabaseName: "iket"},
			want: "explicit-database-flags",
		},
		{
			name: "explicit storage override",
			opts: runCommandOptions{StorageMode: "sqlite", SQLitePath: ".iket-admin/sqlite/iket.db"},
			want: "explicit-storage-override",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := inferMigrationResolutionMode(tc.opts); got != tc.want {
				t.Fatalf("inferMigrationResolutionMode() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCollectMigratePlanIncludesCommandAndTargets(t *testing.T) {
	report, err := collectMigratePlan(runCommandOptions{
		ConfigPath:   "config/config.yaml",
		ServicesPath: "config/service.yaml",
		MigrateOnly:  true,
		StorageMode:  "sqlite",
		SQLitePath:   ".iket-admin/sqlite/iket.db",
		ServerBinary: "/tmp/iket-server",
		PrintConfig:  true,
	})
	if err != nil {
		t.Fatalf("collectMigratePlan returned error: %v", err)
	}
	if report.ServerBinary != "/tmp/iket-server" {
		t.Fatalf("expected explicit server binary, got %#v", report)
	}
	if report.ResolutionMode != "explicit-storage-override" {
		t.Fatalf("expected explicit storage override mode, got %#v", report)
	}
	if !strings.Contains(report.CommandLine, "--migrate-only") || !strings.Contains(report.CommandLine, "--print-config") {
		t.Fatalf("expected migration plan command to include migrate-only and print-config, got %q", report.CommandLine)
	}
	if !reflect.DeepEqual(report.Targets, []string{"scaffold", "storage"}) {
		t.Fatalf("expected stable migration targets, got %#v", report.Targets)
	}
}

func TestMigratePlanReportJSONUsesStableFieldNames(t *testing.T) {
	report := migratePlanReport{
		ServerBinary:   "/tmp/iket-server",
		CommandLine:    "/tmp/iket-server --migrate-only",
		ConfigPath:     "config/config.yaml",
		ServicesPath:   "config/service.yaml",
		ResolutionMode: "config-defaults",
		Targets:        []string{"scaffold", "storage"},
		PrintConfig:    false,
	}
	bytes, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("json.Marshal returned error: %v", err)
	}
	encoded := string(bytes)
	for _, expected := range []string{
		`"server_binary"`,
		`"command"`,
		`"config_path"`,
		`"services_path"`,
		`"resolution_mode"`,
		`"targets"`,
		`"print_config"`,
	} {
		if !strings.Contains(encoded, expected) {
			t.Fatalf("expected JSON to contain %q, got %s", expected, encoded)
		}
	}
}
