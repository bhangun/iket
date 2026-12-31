package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

func generateServerScaffold(outputDir, mode, systemdName string, options serverScaffoldOptions, adminPasswordExplicit, forceOverwrite bool) error {
	if strings.TrimSpace(outputDir) == "" {
		outputDir = "."
	}
	rootDir, err := filepath.Abs(outputDir)
	if err != nil {
		return err
	}

	selectedMode, err := normalizeServerMode(mode)
	if err != nil {
		return err
	}
	selectedSystemdName := normalizeSystemdName(systemdName, selectedMode)
	layout := newServerScaffoldLayout(rootDir, selectedSystemdName)

	options, err = resolveServerScaffoldOptions(options, selectedMode, adminPasswordExplicit)
	if err != nil {
		return err
	}
	if err := prepareServerScaffold(layout, selectedMode, options.withEnv, options.withSystemd, forceOverwrite); err != nil {
		return err
	}

	switch selectedMode {
	case "docker":
		return writeDockerScaffold(layout, options)
	case "host":
		return writeHostScaffold(layout, options)
	default:
		return fmt.Errorf("unsupported server mode: %s", selectedMode)
	}
}
