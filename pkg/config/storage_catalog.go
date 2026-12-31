package config

import (
	"fmt"
	"strings"

	"github.com/bhangun/iket/pkg/logging"
)

const (
	StorageModeFile     = "file"
	StorageModeSQLite   = "sqlite"
	StorageModePostgres = "postgres"
)

const DefaultSQLitePath = ".iket-admin/sqlite/iket.db"

type storageProviderFactory func(storage StorageConfig, fileProvider Provider, logger *logging.Logger) (Provider, error)

type storageModeDefinition struct {
	Mode                          string
	SupportsMigrations            bool
	MissingLocationNeedsMigration bool
	SchemaVersion                 int
	DriverName                    string
	Location                      func(StorageConfig) string
	RedactLocation                func(string) string
	Validate                      func(StorageConfig) error
	ProviderFactory               storageProviderFactory
}

func storageModeDefinitions() []storageModeDefinition {
	return []storageModeDefinition{
		{
			Mode: StorageModeFile,
			ProviderFactory: func(_ StorageConfig, fileProvider Provider, _ *logging.Logger) (Provider, error) {
				if fileProvider == nil {
					return nil, fmt.Errorf("file provider is required")
				}
				return fileProvider, nil
			},
		},
		{
			Mode:                          StorageModeSQLite,
			SupportsMigrations:            true,
			MissingLocationNeedsMigration: true,
			SchemaVersion:                 sqliteSchemaVersion,
			DriverName:                    sqliteDriverName,
			Location:                      effectiveSQLiteLocation,
			RedactLocation:                identityStorageLocation,
			ProviderFactory: func(storage StorageConfig, fileProvider Provider, logger *logging.Logger) (Provider, error) {
				provider := NewSQLiteProvider(effectiveSQLiteLocation(storage), fileProvider, logger)
				if storage.EffectiveMirrorFiles() && fileProvider != nil {
					return NewMirroringProvider(provider, fileProvider), nil
				}
				return provider, nil
			},
		},
		{
			Mode:               StorageModePostgres,
			SupportsMigrations: true,
			SchemaVersion:      postgresSchemaVersion,
			DriverName:         postgresDriverName,
			Location:           effectivePostgresLocation,
			RedactLocation:     redactPostgresURL,
			Validate: func(storage StorageConfig) error {
				if strings.TrimSpace(storage.PostgresURL) == "" {
					return validationError("storage.postgres_url", "postgres_url is required when storage mode is postgres")
				}
				return nil
			},
			ProviderFactory: func(storage StorageConfig, fileProvider Provider, logger *logging.Logger) (Provider, error) {
				provider := NewPostgresProvider(effectivePostgresLocation(storage), fileProvider, logger)
				if storage.EffectiveMirrorFiles() && fileProvider != nil {
					return NewMirroringProvider(provider, fileProvider), nil
				}
				return provider, nil
			},
		},
	}
}

func storageModeDefinitionFor(mode string) (storageModeDefinition, bool) {
	mode = normalizeStorageMode(mode)
	for _, definition := range storageModeDefinitions() {
		if definition.Mode == mode {
			return definition, true
		}
	}
	return storageModeDefinition{}, false
}

func KnownStorageModes() []string {
	definitions := storageModeDefinitions()
	out := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		out = append(out, definition.Mode)
	}
	return out
}

func normalizeStorageMode(mode string) string {
	return strings.ToLower(strings.TrimSpace(mode))
}

func effectiveSQLiteLocation(storage StorageConfig) string {
	if location := strings.TrimSpace(storage.SQLitePath); location != "" {
		return location
	}
	return DefaultSQLitePath
}

func effectivePostgresLocation(storage StorageConfig) string {
	return strings.TrimSpace(storage.PostgresURL)
}

func identityStorageLocation(location string) string {
	return location
}

func NewStorageProvider(storage StorageConfig, fileProvider Provider, logger *logging.Logger) (Provider, error) {
	definition, ok := storageModeDefinitionFor(storage.EffectiveMode())
	if !ok || definition.ProviderFactory == nil {
		return nil, fmt.Errorf("unsupported storage backend %q", storage.EffectiveMode())
	}
	return definition.ProviderFactory(storage, fileProvider, logger)
}
