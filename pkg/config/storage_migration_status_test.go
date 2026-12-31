package config

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectStorageMigrationStatusFileMode(t *testing.T) {
	status, err := InspectStorageMigrationStatus(StorageConfig{Mode: StorageModeFile})
	if err != nil {
		t.Fatalf("InspectStorageMigrationStatus returned error: %v", err)
	}
	if status.SupportsMigrations {
		t.Fatalf("expected file mode not to support migrations, got %#v", status)
	}
	if status.NeedsMigration {
		t.Fatalf("expected file mode not to need migrations, got %#v", status)
	}
}

func TestInspectStorageMigrationStatusSQLiteMissingDB(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sqlite", "iket.db")
	status, err := InspectStorageMigrationStatus(StorageConfig{
		Mode:       StorageModeSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("InspectStorageMigrationStatus returned error: %v", err)
	}
	if !status.SupportsMigrations || !status.NeedsMigration {
		t.Fatalf("expected missing sqlite db to require migration, got %#v", status)
	}
	if status.CurrentVersion != 0 || status.TargetVersion != 1 {
		t.Fatalf("unexpected sqlite versions: %#v", status)
	}
}

func TestInspectStorageMigrationStatusSQLiteExistingVersion(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sqlite", "iket.db")
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		t.Fatalf("mkdir sqlite dir: %v", err)
	}
	db, err := sql.Open(sqliteDriverName, dbPath)
	if err != nil {
		t.Fatalf("sql.Open returned error: %v", err)
	}
	defer db.Close()

	if _, err := db.Exec(`
CREATE TABLE iket_schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at TEXT NOT NULL
);
INSERT INTO iket_schema_migrations(version, applied_at) VALUES(1, '2026-05-25T00:00:00Z');
`); err != nil {
		t.Fatalf("seed sqlite schema version: %v", err)
	}

	status, err := InspectStorageMigrationStatus(StorageConfig{
		Mode:       StorageModeSQLite,
		SQLitePath: dbPath,
	})
	if err != nil {
		t.Fatalf("InspectStorageMigrationStatus returned error: %v", err)
	}
	if status.CurrentVersion != 1 || status.TargetVersion != 1 {
		t.Fatalf("unexpected sqlite versions: %#v", status)
	}
	if status.NeedsMigration {
		t.Fatalf("expected sqlite version 1 not to need migration, got %#v", status)
	}
}

func TestStorageMigrationStatusJSONUsesStableFieldNames(t *testing.T) {
	status := StorageMigrationStatus{
		Mode:               StorageModeSQLite,
		RedactedLocation:   DefaultSQLitePath,
		CurrentVersion:     0,
		TargetVersion:      1,
		NeedsMigration:     true,
		SupportsMigrations: true,
	}
	bytes, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("json.Marshal returned error: %v", err)
	}
	encoded := string(bytes)
	for _, expected := range []string{
		`"mode"`,
		`"redacted_location"`,
		`"current_version"`,
		`"target_version"`,
		`"needs_migration"`,
		`"supports_migrations"`,
	} {
		if !strings.Contains(encoded, expected) {
			t.Fatalf("expected JSON to contain %q, got %s", expected, encoded)
		}
	}
}
