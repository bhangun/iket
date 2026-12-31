package main

import "fmt"

// serverScaffoldOptions contains the values used to render a deployment scaffold.
// Docker-only values remain empty when generating a host-mode scaffold.
type serverScaffoldOptions struct {
	imageName        string
	adminPassword    string
	databasePassword string
	httpPort         string
	httpsPort        string
	enrollmentPort   string
	timezone         string
	currentUID       string
	currentGID       string
	withEnv          bool
	withSystemd      bool
}

func resolveServerScaffoldOptions(options serverScaffoldOptions, mode string, adminPasswordExplicit bool) (serverScaffoldOptions, error) {
	adminPassword, err := resolveScaffoldAdminPassword(options.adminPassword, adminPasswordExplicit)
	if err != nil {
		return serverScaffoldOptions{}, err
	}
	options.adminPassword = adminPassword

	if mode == "docker" && options.withEnv {
		options.databasePassword, err = generateScaffoldSecret()
		if err != nil {
			return serverScaffoldOptions{}, fmt.Errorf("generate database password: %w", err)
		}
	}
	return options, nil
}
