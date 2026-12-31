package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func buildBasicDockerBundle(layout serverScaffoldLayout, adminPassword, databasePassword string) (generatedScaffoldBundle, error) {
	quotedAdminPassword, err := quoteScaffoldYAMLString(adminPassword)
	if err != nil {
		return generatedScaffoldBundle{}, fmt.Errorf("encode admin password for YAML: %w", err)
	}
	return generatedScaffoldBundle{
		RootDir: layout.rootDir,
		Files: map[string]string{
			layout.composePath:  fmt.Sprintf(prebuiltDockerComposeTemplate, "bhangun/iket:latest", "7100", "8443", "9443", "UTC"),
			layout.configPath:   fmt.Sprintf(prebuiltConfigTemplate, quotedAdminPassword),
			layout.servicesPath: serviceConfigTemplate,
			layout.envPath:      fmt.Sprintf(prebuiltEnvTemplate, "bhangun/iket:latest", fmt.Sprintf("%d", os.Getuid()), fmt.Sprintf("%d", os.Getgid()), "7100", "8443", "9443", databasePassword, "UTC"),
		},
	}, nil
}

func buildAdvancedDockerBundle(layout serverScaffoldLayout, answers dockerWizardAnswers) (generatedScaffoldBundle, error) {
	composeContent := renderGeneratedDockerCompose(answers)
	configContent, err := buildGeneratedDockerConfigYAML(answers)
	if err != nil {
		return generatedScaffoldBundle{}, err
	}
	serviceContent, err := buildGeneratedServiceYAML(answers)
	if err != nil {
		return generatedScaffoldBundle{}, err
	}
	databasePassword := ""
	if answers.WithEnv {
		databasePassword, err = generateScaffoldSecret()
		if err != nil {
			return generatedScaffoldBundle{}, fmt.Errorf("generate database password: %w", err)
		}
	}
	envContent := fmt.Sprintf(prebuiltEnvTemplate, answers.ImageName, answers.UID, answers.GID, answers.HTTPPort, answers.HTTPSPort, answers.EnrollmentPort, databasePassword, answers.Timezone)
	systemdContent := fmt.Sprintf(dockerSystemdTemplate, layout.rootDir)

	files := map[string]string{
		layout.composePath:  composeContent,
		layout.configPath:   configContent,
		layout.servicesPath: serviceContent,
	}
	if answers.WithEnv {
		files[layout.envPath] = envContent
	}
	if answers.WithSystemd {
		files[layout.systemdPath] = systemdContent
	}

	return generatedScaffoldBundle{
		RootDir: layout.rootDir,
		Files:   files,
	}, nil
}

func emitScaffoldBundle(layout serverScaffoldLayout, bundle generatedScaffoldBundle, mode string, overwrite bool) error {
	switch normalizeOutputMode(mode) {
	case "preview":
		printScaffoldBundle(bundle, false)
		return nil
	case "stdout":
		printScaffoldBundle(bundle, true)
		return nil
	default:
		return writeScaffoldBundle(layout, bundle, overwrite)
	}
}

func writeScaffoldBundle(layout serverScaffoldLayout, bundle generatedScaffoldBundle, overwrite bool) error {
	withEnv := bundleHasPath(bundle, layout.envPath)
	withSystemd := bundleHasPath(bundle, layout.systemdPath)
	if err := prepareServerScaffold(layout, "docker", withEnv, withSystemd, overwrite); err != nil {
		return err
	}
	paths := sortedBundlePaths(bundle)
	for _, path := range paths {
		var err error
		if path == layout.configPath || path == layout.envPath {
			err = writeScaffoldSecretFile(path, []byte(bundle.Files[path]))
		} else {
			err = os.WriteFile(path, []byte(bundle.Files[path]), 0644)
		}
		if err != nil {
			return err
		}
	}

	fmt.Printf("Generated Docker scaffold in %s\n", layout.rootDir)
	for _, path := range paths {
		fmt.Printf("  - %s\n", path)
	}
	if withEnv {
		fmt.Printf("  - %s\n", layout.envPath)
	}
	if withSystemd {
		fmt.Printf("  - %s\n", layout.systemdPath)
	}
	fmt.Printf("  - %s\n", layout.certsDir)
	fmt.Printf("  - %s\n", layout.logsDir)
	fmt.Println()
	fmt.Println("Next steps:")
	fmt.Printf("  1. Review %s for your generated security, governance, and plugin settings.\n", layout.configPath)
	fmt.Printf("  2. Review %s for the starter service and route policy scaffold.\n", layout.servicesPath)
	fmt.Printf("  3. Start Iket with: cd %s && docker compose up -d\n", layout.rootDir)
	fmt.Printf("  4. Wait for first boot to auto-generate TLS assets in %s.\n", layout.certsDir)
	fmt.Printf("  5. Bootstrap your first trusted admin context with: iket setup docker --cert-dir %s --url https://<server>:8443\n", layout.certsDir)
	return nil
}

func printScaffoldBundle(bundle generatedScaffoldBundle, stdoutOnly bool) {
	paths := sortedBundlePaths(bundle)
	if !stdoutOnly {
		fmt.Printf("Preview Docker scaffold for %s\n", bundle.RootDir)
		fmt.Println("----------------------------------------")
	}
	for _, path := range paths {
		rel := path
		if bundle.RootDir != "" {
			if short, err := filepath.Rel(bundle.RootDir, path); err == nil {
				rel = short
			}
		}
		fmt.Printf("=== %s ===\n%s\n", rel, strings.TrimRight(bundle.Files[path], "\n"))
		if !strings.HasSuffix(bundle.Files[path], "\n") {
			fmt.Println()
		}
	}
}

func sortedBundlePaths(bundle generatedScaffoldBundle) []string {
	paths := make([]string, 0, len(bundle.Files))
	for path := range bundle.Files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func bundleHasPath(bundle generatedScaffoldBundle, path string) bool {
	_, ok := bundle.Files[path]
	return ok
}

func normalizeOutputMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "preview", "stdout":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "write"
	}
}

func ensureScaffoldTargets(layout serverScaffoldLayout, withEnv, withSystemd, overwrite bool) error {
	if overwrite {
		return nil
	}
	paths := []string{layout.composePath, layout.configPath, layout.servicesPath}
	if withEnv {
		paths = append(paths, layout.envPath)
	}
	if withSystemd {
		paths = append(paths, layout.systemdPath)
	}
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists; rerun the generator and allow overwrite or choose a different output directory", path)
		}
	}
	return nil
}

