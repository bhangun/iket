package main

import (
	"path/filepath"
	"testing"
)

func TestNewServerScaffoldLayoutDerivesAllPaths(t *testing.T) {
	root := filepath.Join("tmp", "iket-deployment")
	layout := newServerScaffoldLayout(root, "custom-iket.service")

	tests := map[string]struct {
		got  string
		want string
	}{
		"root directory":      {layout.rootDir, root},
		"config directory":    {layout.configDir, filepath.Join(root, "config")},
		"certificates":        {layout.certsDir, filepath.Join(root, "certs")},
		"logs":                {layout.logsDir, filepath.Join(root, "logs")},
		"compose file":        {layout.composePath, filepath.Join(root, "docker-compose.yaml")},
		"main config":         {layout.configPath, filepath.Join(root, "config", "config.yaml")},
		"services config":     {layout.servicesPath, filepath.Join(root, "config", "service.yaml")},
		"environment file":    {layout.envPath, filepath.Join(root, ".env")},
		"systemd unit":        {layout.systemdPath, filepath.Join(root, "custom-iket.service")},
		"sqlite directory":    {layout.sqliteDir, filepath.Join(root, ".iket-admin", "sqlite")},
		"sqlite database":     {layout.sqlitePath, filepath.Join(root, ".iket-admin", "sqlite", "iket.db")},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			if test.got != test.want {
				t.Fatalf("expected %q, got %q", test.want, test.got)
			}
		})
	}
}
