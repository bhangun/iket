package api

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultAdminDataDir = ".iket-admin"
	adminDataDirEnv     = "IKET_ADMIN_DATA_DIR"
)

func adminDataDir() string {
	if dir := strings.TrimSpace(os.Getenv(adminDataDirEnv)); dir != "" {
		return filepath.Clean(dir)
	}
	return defaultAdminDataDir
}

func certificatesDir() string {
	return adminDataPath("certificates")
}

func backupsDir() string {
	return adminDataPath("backups")
}

func enrollmentTokensDir() string {
	return adminDataPath("enrollment-tokens")
}

func revisionsDir() string {
	return adminDataPath("revisions")
}

func proposalsDir() string {
	return adminDataPath("proposals")
}

func notificationDeliveriesDir() string {
	return adminDataPath("notification-deliveries")
}

func adminDataPath(parts ...string) string {
	segments := append([]string{adminDataDir()}, parts...)
	return filepath.Join(segments...)
}
