package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func writeDockerScaffold(layout serverScaffoldLayout, options serverScaffoldOptions) error {
	files, err := renderDockerScaffold(layout, options)
	if err != nil {
		return err
	}
	if err := writeRenderedScaffoldFiles(files); err != nil {
		return err
	}

	fmt.Printf("Generated Docker server scaffold in %s\n", layout.rootDir)
	fmt.Printf("  - %s\n", layout.composePath)
	fmt.Printf("  - %s\n", layout.configPath)
	fmt.Printf("  - %s\n", layout.servicesPath)
	if options.withEnv {
		fmt.Printf("  - %s\n", layout.envPath)
	}
	if options.withSystemd {
		fmt.Printf("  - %s\n", layout.systemdPath)
	}
	fmt.Printf("  - %s\n", layout.certsDir)
	fmt.Printf("  - %s\n", layout.logsDir)
	fmt.Println()
	fmt.Println("Next steps:")
	fmt.Printf("  1. Keep %s private; its bootstrap credentials are already configured.\n", layout.configPath)
	fmt.Printf("  2. Review %s and replace the example upstream/service routes.\n", layout.servicesPath)
	if options.withEnv {
		fmt.Printf("  3. Adjust %s if you want different ports, image tags, database credentials, or UID/GID mapping.\n", layout.envPath)
	}
	fmt.Printf("  4. Start Iket with: cd %s && docker compose up -d\n", layout.rootDir)
	fmt.Printf("  5. Docker also starts an internal PostgreSQL service for Iket on the compose network only, so no host PostgreSQL port is used by default.\n")
	fmt.Printf("  6. Wait for first boot to auto-generate TLS assets in %s (ca.crt, ca.key, server.crt, server.key).\n", layout.certsDir)
	if options.withSystemd {
		fmt.Printf("  7. Install the service with: sudo cp %s /etc/systemd/system/%s && sudo systemctl daemon-reload && sudo systemctl enable --now %s\n", layout.systemdPath, filepath.Base(layout.systemdPath), strings.TrimSuffix(filepath.Base(layout.systemdPath), ".service"))
	}
	fmt.Printf("  8. On the trusted server host, bootstrap the first local admin context with: iket setup docker --cert-dir %s --url https://<server>:8443\n", layout.certsDir)
	fmt.Printf("  9. Use enrollment tokens later for additional remote admins: iket enroll create-token --name <admin-name> --out ./enroll.json\n")
	return nil
}

func writeHostScaffold(layout serverScaffoldLayout, options serverScaffoldOptions) error {
	files, err := renderHostScaffold(layout, options)
	if err != nil {
		return err
	}
	if err := writeRenderedScaffoldFiles(files); err != nil {
		return err
	}

	fmt.Printf("Generated host server scaffold in %s\n", layout.rootDir)
	fmt.Printf("  - %s\n", layout.configPath)
	fmt.Printf("  - %s\n", layout.servicesPath)
	if options.withEnv {
		fmt.Printf("  - %s\n", layout.envPath)
	}
	if options.withSystemd {
		fmt.Printf("  - %s\n", layout.systemdPath)
	}
	fmt.Printf("  - %s\n", layout.certsDir)
	fmt.Printf("  - %s\n", layout.logsDir)
	fmt.Println()
	fmt.Println("Next steps:")
	fmt.Printf("  1. Keep %s private; its bootstrap credentials are already configured.\n", layout.configPath)
	fmt.Printf("  2. Review %s and replace the example upstream/service routes.\n", layout.servicesPath)
	if options.withEnv {
		fmt.Printf("  3. Adjust %s if you want different ports or PostgreSQL connection settings.\n", layout.envPath)
	}
	fmt.Printf("  4. Start Iket with: iket-server --config %s --services %s\n", layout.configPath, layout.servicesPath)
	fmt.Printf("  5. Wait for first boot to auto-generate TLS assets in %s (ca.crt, ca.key, server.crt, server.key).\n", layout.certsDir)
	if options.withSystemd {
		fmt.Printf("  6. Install the service with: sudo cp %s /etc/systemd/system/%s && sudo systemctl daemon-reload && sudo systemctl enable --now %s\n", layout.systemdPath, filepath.Base(layout.systemdPath), strings.TrimSuffix(filepath.Base(layout.systemdPath), ".service"))
	}
	fmt.Printf("  7. On the trusted server host, bootstrap the first local admin context with: iket setup docker --cert-dir %s --url https://<server>:8443\n", layout.certsDir)
	fmt.Printf("  8. Bootstrap remote admin machines later with enrollment: iket enroll create-token --name <admin-name> --out ./enroll.json\n")
	return nil
}
