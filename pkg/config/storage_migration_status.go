package config

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
)

type StorageMigrationStatus struct {
	Mode               string `json:"mode"`
	Location           string `json:"location,omitempty"`
	RedactedLocation   string `json:"redacted_location,omitempty"`
	CurrentVersion     int    `json:"current_version"`
	TargetVersion      int    `json:"target_version"`
	NeedsMigration     bool   `json:"needs_migration"`
	SupportsMigrations bool   `json:"supports_migrations"`
}

func InspectStorageMigrationStatus(storage StorageConfig) (StorageMigrationStatus, error) {
	mode := storage.EffectiveMode()
	status := StorageMigrationStatus{
		Mode: mode,
	}

	definition, ok := storageModeDefinitionFor(mode)
	if !ok {
		return status, fmt.Errorf("unsupported storage mode %q", mode)
	}
	if !definition.SupportsMigrations {
		return status, nil
	}
	location := definition.Location(storage)
	status.Location = location
	status.RedactedLocation = location
	if definition.RedactLocation != nil {
		status.RedactedLocation = definition.RedactLocation(location)
	}
	status.TargetVersion = definition.SchemaVersion
	status.SupportsMigrations = true
	if definition.MissingLocationNeedsMigration {
		if _, err := os.Stat(location); os.IsNotExist(err) {
			status.NeedsMigration = true
			return status, nil
		}
	}
	version, err := readSchemaVersion(definition.DriverName, location)
	if err != nil {
		return status, err
	}
	status.CurrentVersion = version
	status.NeedsMigration = version < status.TargetVersion
	return status, nil
}

func readSchemaVersion(driverName string, location string) (int, error) {
	db, err := sql.Open(driverName, location)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	var version int
	err = db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM iket_schema_migrations`).Scan(&version)
	if err != nil {
		if isMissingSchemaMigrationsTableError(err) {
			return 0, nil
		}
		return 0, err
	}
	return version, nil
}

func isMissingSchemaMigrationsTableError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table: iket_schema_migrations") ||
		strings.Contains(message, `relation "iket_schema_migrations" does not exist`)
}
