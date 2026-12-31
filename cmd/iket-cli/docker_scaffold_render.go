package main

import (
	"fmt"
	"os"
	"path/filepath"
)

type renderedScaffoldFile struct {
	path    string
	content []byte
	secret  bool
}

func renderDockerScaffold(layout serverScaffoldLayout, options serverScaffoldOptions) ([]renderedScaffoldFile, error) {
	quotedAdminPassword, err := quoteScaffoldYAMLString(options.adminPassword)
	if err != nil {
		return nil, fmt.Errorf("encode admin password for YAML: %w", err)
	}

	files := []renderedScaffoldFile{
		{path: layout.composePath, content: []byte(fmt.Sprintf(prebuiltDockerComposeTemplate, options.imageName, options.httpPort, options.httpsPort, options.enrollmentPort, options.timezone))},
		{path: layout.configPath, content: []byte(fmt.Sprintf(prebuiltConfigTemplate, quotedAdminPassword)), secret: true},
		{path: layout.servicesPath, content: []byte(serviceConfigTemplate)},
	}
	if options.withEnv {
		files = append(files, renderedScaffoldFile{
			path: layout.envPath,
			content: []byte(fmt.Sprintf(prebuiltEnvTemplate, options.imageName, options.currentUID, options.currentGID, options.httpPort, options.httpsPort, options.enrollmentPort, options.databasePassword, options.timezone)),
			secret: true,
		})
	}
	if options.withSystemd {
		files = append(files, renderedScaffoldFile{
			path: layout.systemdPath,
			content: []byte(fmt.Sprintf(dockerSystemdTemplate, layout.rootDir)),
		})
	}
	return files, nil
}

func renderHostScaffold(layout serverScaffoldLayout, options serverScaffoldOptions) ([]renderedScaffoldFile, error) {
	quotedAdminPassword, err := quoteScaffoldYAMLString(options.adminPassword)
	if err != nil {
		return nil, fmt.Errorf("encode admin password for YAML: %w", err)
	}

	configContent := fmt.Sprintf(
		hostConfigTemplate,
		options.httpPort,
		options.httpsPort,
		options.httpsPort,
		options.enrollmentPort,
		filepath.Join(layout.certsDir, "server.crt"),
		filepath.Join(layout.certsDir, "server.key"),
		filepath.Join(layout.certsDir, "ca.crt"),
		quotedAdminPassword,
	)
	files := []renderedScaffoldFile{
		{path: layout.configPath, content: []byte(configContent), secret: true},
		{path: layout.servicesPath, content: []byte(serviceConfigTemplate)},
	}
	if options.withEnv {
		files = append(files, renderedScaffoldFile{
			path: layout.envPath,
			content: []byte(fmt.Sprintf(hostEnvTemplate, layout.configPath, layout.servicesPath, options.httpPort, options.httpsPort, options.enrollmentPort, options.timezone)),
			secret: true,
		})
	}
	if options.withSystemd {
		files = append(files, renderedScaffoldFile{
			path: layout.systemdPath,
			content: []byte(fmt.Sprintf(hostSystemdTemplate, layout.rootDir, layout.envPath, "/usr/local/bin/iket-server", layout.configPath, layout.servicesPath)),
		})
	}
	return files, nil
}

func writeRenderedScaffoldFiles(files []renderedScaffoldFile) error {
	for _, file := range files {
		// Never follow a destination symlink: --force must not redirect generated
		// configuration or credentials outside the selected scaffold directory.
		info, err := os.Lstat(file.path)
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write scaffold file %s: destination is a symlink", file.path)
		}
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("inspect scaffold file %s: %w", file.path, err)
		}

		if file.secret {
			err = writeScaffoldSecretFile(file.path, file.content)
		} else {
			err = os.WriteFile(file.path, file.content, 0644)
			if err == nil {
				err = os.Chmod(file.path, 0644)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}
