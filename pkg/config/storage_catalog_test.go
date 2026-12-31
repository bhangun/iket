package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestStorageModeCatalogEntriesAreUnique(t *testing.T) {
	assertUniqueNonEmptyValues(t, "storage mode", KnownStorageModes())
	for _, mode := range KnownStorageModes() {
		if _, ok := storageModeDefinitionFor(mode); !ok {
			t.Fatalf("expected storage mode %q to resolve from catalog", mode)
		}
	}
}

func TestStorageModeCatalogOrder(t *testing.T) {
	want := []string{StorageModeFile, StorageModeSQLite, StorageModePostgres}
	if got := KnownStorageModes(); !reflect.DeepEqual(got, want) {
		t.Fatalf("expected known storage modes %v, got %v", want, got)
	}
}

func TestStorageModeCatalogDeclaresMigrationMetadata(t *testing.T) {
	file, ok := storageModeDefinitionFor(StorageModeFile)
	if !ok || file.SupportsMigrations {
		t.Fatalf("expected file storage mode without migrations, got %+v", file)
	}

	sqlite, ok := storageModeDefinitionFor(StorageModeSQLite)
	if !ok ||
		!sqlite.SupportsMigrations ||
		!sqlite.MissingLocationNeedsMigration ||
		sqlite.DriverName != sqliteDriverName ||
		sqlite.SchemaVersion != sqliteSchemaVersion {
		t.Fatalf("expected sqlite migration metadata, got %+v", sqlite)
	}
	if got := sqlite.Location(StorageConfig{}); got != DefaultSQLitePath {
		t.Fatalf("expected sqlite default location, got %q", got)
	}

	postgres, ok := storageModeDefinitionFor(StorageModePostgres)
	if !ok ||
		!postgres.SupportsMigrations ||
		postgres.MissingLocationNeedsMigration ||
		postgres.DriverName != postgresDriverName ||
		postgres.SchemaVersion != postgresSchemaVersion {
		t.Fatalf("expected postgres migration metadata, got %+v", postgres)
	}
	if got := postgres.RedactLocation("postgres://user:pass@db:5432/iket?sslmode=disable"); !strings.Contains(got, "****") {
		t.Fatalf("expected postgres location redaction, got %q", got)
	}
}

func TestNewStorageProviderBuildsConfiguredProvider(t *testing.T) {
	fileProvider := &stubProvider{}

	provider, err := NewStorageProvider(StorageConfig{Mode: StorageModeFile}, fileProvider, nil)
	if err != nil {
		t.Fatalf("NewStorageProvider returned error for file mode: %v", err)
	}
	if provider != fileProvider {
		t.Fatalf("expected file mode to return bootstrap file provider")
	}

	noMirror := false
	provider, err = NewStorageProvider(StorageConfig{
		Mode:        StorageModeSQLite,
		SQLitePath:  ":memory:",
		MirrorFiles: &noMirror,
	}, fileProvider, nil)
	if err != nil {
		t.Fatalf("NewStorageProvider returned error for sqlite mode: %v", err)
	}
	if _, ok := provider.(*SQLiteProvider); !ok {
		t.Fatalf("expected sqlite mode without mirrors to build SQLiteProvider, got %T", provider)
	}

	provider, err = NewStorageProvider(StorageConfig{
		Mode:        StorageModePostgres,
		PostgresURL: "postgres://user:pass@db:5432/iket?sslmode=disable",
	}, fileProvider, nil)
	if err != nil {
		t.Fatalf("NewStorageProvider returned error for postgres mode: %v", err)
	}
	if _, ok := provider.(*MirroringProvider); !ok {
		t.Fatalf("expected postgres mode with default mirroring to build MirroringProvider, got %T", provider)
	}
}

func TestNewStorageProviderRejectsUnsupportedMode(t *testing.T) {
	if _, err := NewStorageProvider(StorageConfig{Mode: "oracle"}, &stubProvider{}, nil); err == nil {
		t.Fatalf("expected unsupported storage mode to fail")
	}
}
