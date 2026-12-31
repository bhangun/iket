package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func runDockerGenerationWizard(options genWizardOptions) error {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("Iket Docker Generator")
	fmt.Println("---------------------")

	profileDefault := "basic"
	answers := newDefaultDockerWizardAnswers()
	if strings.TrimSpace(options.PresetPath) != "" {
		loadedAnswers, err := loadDockerWizardPreset(options.PresetPath)
		if err != nil {
			return err
		}
		answers = loadedAnswers
		profileDefault = "advanced"
		fmt.Printf("Loaded preset defaults from %s\n", strings.TrimSpace(options.PresetPath))
	}
	envOverrides, err := collectDockerPresetEnvOverrides(options.EnvPrefix)
	if err != nil {
		return err
	}
	if err := applyDockerPresetOverrides(&answers, append(envOverrides, options.PresetOverrides...)); err != nil {
		return err
	}
	if options.AutoApprove {
		if strings.TrimSpace(options.PresetPath) == "" {
			return fmt.Errorf("--yes requires --preset for non-interactive Docker generation")
		}
		return finalizeAdvancedDockerGeneration(reader, options, answers)
	}

	profile := promptChoice(reader, "Iket profile configuration", []string{"basic", "advanced"}, profileDefault)
	if profile == "basic" {
		outputDir := promptString(reader, "Output directory", "./iket-docker")
		outputMode := promptChoice(reader, "Generator output mode", []string{"write", "preview", "stdout"}, "write")
		return generateBasicDockerScaffold(outputDir, outputMode)
	}

	answers.OutputDir = promptString(reader, "Output directory", answers.OutputDir)
	answers.OutputMode = promptChoice(reader, "Generator output mode", []string{"write", "preview", "stdout"}, answers.OutputMode)
	answers.DeploymentName = normalizeDeploymentName(promptString(reader, "Deployment name", answers.DeploymentName))
	answers.ImageName = promptString(reader, "Iket image", answers.ImageName)
	answers.Timezone = promptString(reader, "Timezone", answers.Timezone)
	answers.HTTPPort = promptString(reader, "Published HTTP port", answers.HTTPPort)
	answers.HTTPSPort = promptString(reader, "Published admin HTTPS port", answers.HTTPSPort)
	answers.EnrollmentPort = promptString(reader, "Published enrollment port", answers.EnrollmentPort)
	answers.EnableBasicAuth = promptYesNo(reader, "Enable global basic auth for all gateway traffic", answers.EnableBasicAuth)
	answers.ServerNames = promptCSV(reader, "TLS server names", answers.ServerNames)
	answers.ServerIPs = promptCSV(reader, "TLS server IPs", answers.ServerIPs)
	featureSelection := promptChoice(reader, "Starter security mode", []string{"public", "apikey", "jwt", "oauth2"}, answers.AuthMode)
	answers.AuthMode = featureSelection
	if answers.AuthMode == "apikey" {
		answers.APIKeyHeaderName = promptString(reader, "API key header name", answers.APIKeyHeaderName)
		answers.APIKeyClientID = promptString(reader, "Bootstrap client ID", answers.APIKeyClientID)
		answers.APIKeyClientName = promptString(reader, "Bootstrap client name", answers.APIKeyClientName)
		answers.APIKeyClientKey = promptString(reader, "Bootstrap client key", answers.APIKeyClientKey)
		answers.APIKeyClientGroup = promptString(reader, "Client group", answers.APIKeyClientGroup)
		answers.APIKeyScopes = promptCSV(reader, "Client scopes", answers.APIKeyScopes)
	} else if answers.AuthMode == "jwt" {
		answers.JWTAlgorithm = promptChoice(reader, "JWT algorithm", []string{"HS256", "RS256"}, answers.JWTAlgorithm)
		if answers.JWTAlgorithm == "HS256" {
			answers.JWTSecret = promptString(reader, "JWT shared secret", answers.JWTSecret)
		} else {
			answers.JWTPublicKeyFile = promptString(reader, "JWT public key file inside container", answers.JWTPublicKeyFile)
		}
		answers.APIKeyScopes = promptCSV(reader, "JWT-required scopes", answers.APIKeyScopes)
	} else if answers.AuthMode == "oauth2" {
		answers.OAuth2IntrospectURL = promptString(reader, "OAuth2 introspection URL", answers.OAuth2IntrospectURL)
		answers.OAuth2ClientID = promptString(reader, "OAuth2 client ID", answers.OAuth2ClientID)
		answers.OAuth2ClientSecret = promptString(reader, "OAuth2 client secret", answers.OAuth2ClientSecret)
		answers.APIKeyScopes = promptCSV(reader, "OAuth2-required scopes", answers.APIKeyScopes)
	}
	answers.Services = promptServices(reader, answers)

	answers.GovernancePreset = promptChoice(reader, "Governance policy", []string{"none", "standard", "strict"}, answers.GovernancePreset)
	answers.WithEnv = promptYesNo(reader, "Generate .env overrides", answers.WithEnv)
	answers.WithSystemd = promptYesNo(reader, "Generate a systemd unit", answers.WithSystemd)
	if answers.WithSystemd {
		answers.SystemdName = promptString(reader, "Systemd filename", normalizeSystemdName(answers.SystemdName, "docker"))
	}
	answers.Overwrite = promptYesNo(reader, "Overwrite existing scaffold files if present", answers.Overwrite)
	return finalizeAdvancedDockerGeneration(reader, options, answers)
}

func finalizeAdvancedDockerGeneration(reader *bufio.Reader, options genWizardOptions, answers dockerWizardAnswers) error {
	if err := validateDockerWizardAnswers(answers); err != nil {
		return err
	}
	printAdvancedDockerSummary(answers)
	warnings := collectDockerWizardWarnings(answers)
	matchingWarnings, err := matchDockerWarningsForPolicy(warnings, options.FailOnWarnings)
	if err != nil {
		return err
	}
	if strings.TrimSpace(options.PrintWarningSummary) != "" {
		reportText, err := formatDockerWarningReport(options.PrintWarningSummary, answers, warnings, options.FailOnWarnings, matchingWarnings)
		if err != nil {
			return err
		}
		fmt.Print(reportText)
	}
	if strings.TrimSpace(options.WarningReport) != "" {
		if err := writeDockerWarningReport(options.WarningReport, options.WarningReportFormat, answers, warnings, options.FailOnWarnings, matchingWarnings); err != nil {
			return err
		}
		fmt.Printf("Wrote warning report to %s\n", strings.TrimSpace(options.WarningReport))
	}
	if len(matchingWarnings) > 0 {
		messages := make([]string, 0, len(matchingWarnings))
		for _, warning := range matchingWarnings {
			messages = append(messages, fmt.Sprintf("%s: %s", warning.Category, warning.Message))
		}
		return fmt.Errorf("warning policy blocked generation: %s", strings.Join(messages, "; "))
	}
	if !options.AutoApprove {
		if !promptYesNo(reader, "Generate scaffold with this configuration", true) {
			return fmt.Errorf("generation cancelled")
		}
	} else {
		fmt.Println("Auto-approving generation from preset.")
	}
	if strings.TrimSpace(options.SavePresetPath) != "" {
		if err := saveDockerWizardPreset(options.SavePresetPath, answers); err != nil {
			return err
		}
		fmt.Printf("Saved wizard preset to %s\n", strings.TrimSpace(options.SavePresetPath))
	}
	return writeAdvancedDockerScaffold(answers)
}

func promptString(reader *bufio.Reader, label, defaultValue string) string {
	fmt.Printf("%s [%s]: ", label, defaultValue)
	line, _ := reader.ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return defaultValue
	}
	return line
}

func promptChoice(reader *bufio.Reader, label string, options []string, defaultValue string) string {
	defaultValue = strings.ToLower(strings.TrimSpace(defaultValue))
	optionList := strings.Join(options, "/")
	for {
		answer := strings.ToLower(strings.TrimSpace(promptString(reader, label+" ("+optionList+")", defaultValue)))
		for _, option := range options {
			if answer == strings.ToLower(option) {
				return answer
			}
		}
		fmt.Printf("Please choose one of: %s\n", optionList)
	}
}

func promptYesNo(reader *bufio.Reader, label string, defaultValue bool) bool {
	defaultLabel := "n"
	if defaultValue {
		defaultLabel = "y"
	}
	for {
		answer := strings.ToLower(strings.TrimSpace(promptString(reader, label+" (y/n)", defaultLabel)))
		switch answer {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
		fmt.Println("Please answer y or n.")
	}
}

func promptCSV(reader *bufio.Reader, label string, defaultValues []string) []string {
	defaultValue := strings.Join(defaultValues, ",")
	raw := promptString(reader, label, defaultValue)
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		value := strings.TrimSpace(part)
		if value != "" {
			out = append(out, value)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), defaultValues...)
	}
	return out
}

func promptFloat(reader *bufio.Reader, label string, defaultValue float64) float64 {
	for {
		raw := promptString(reader, label, strconv.FormatFloat(defaultValue, 'f', -1, 64))
		value, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err == nil && value > 0 {
			return value
		}
		fmt.Println("Please enter a positive number.")
	}
}

func promptInt(reader *bufio.Reader, label string, defaultValue int) int {
	for {
		raw := promptString(reader, label, strconv.Itoa(defaultValue))
		value, err := strconv.Atoi(strings.TrimSpace(raw))
		if err == nil && value > 0 {
			return value
		}
		fmt.Println("Please enter a positive integer.")
	}
}

func promptServices(reader *bufio.Reader, answers dockerWizardAnswers) []generatedServiceAnswers {
	fmt.Println()
	fmt.Println("Service wizard")
	fmt.Println("--------------")

	services := make([]generatedServiceAnswers, 0, 2)
	defaultService := defaultGeneratedService(answers)
	serviceIndex := 1
	for {
		fmt.Printf("\nService %d\n", serviceIndex)
		service := generatedServiceAnswers{
			Name:     promptString(reader, "Service name", defaultService.Name),
			Host:     promptString(reader, "Upstream host", defaultService.Host),
			BasePath: normalizePath(promptString(reader, "Base path", defaultService.BasePath), true),
			AuthMode: answers.AuthMode,
		}
		if authModeUsesServiceIdentity(answers.AuthMode) {
			service.Group = promptString(reader, "Service group", defaultService.Group)
			service.Scopes = promptCSV(reader, "Service scopes", defaultService.Scopes)
		}
		service.Routes = promptRoutes(reader, answers, service)
		services = append(services, service)
		serviceIndex++

		if !promptYesNo(reader, "Add another service", false) {
			break
		}
		defaultService = generatedServiceAnswers{
			Name:     fmt.Sprintf("Example Service %d", serviceIndex),
			Host:     "http://localhost:9000/api",
			BasePath: fmt.Sprintf("/service-%d", serviceIndex),
			Group:    defaultService.Group,
			Scopes:   append([]string(nil), defaultService.Scopes...),
			AuthMode: answers.AuthMode,
		}
	}

	return services
}

func promptRoutes(reader *bufio.Reader, answers dockerWizardAnswers, service generatedServiceAnswers) []generatedRouteAnswers {
	routes := make([]generatedRouteAnswers, 0, 2)
	defaultRoute := defaultGeneratedRoute(answers, service.AuthMode)
	routeIndex := 1
	for {
		fmt.Printf("  Route %d\n", routeIndex)
		route := generatedRouteAnswers{
			Path:        normalizePath(promptString(reader, "  Route path", defaultRoute.Path), true),
			Methods:     promptCSV(reader, "  Route methods", defaultRoute.Methods),
			Protocol:    promptChoice(reader, "  Route protocol", []string{"http", "graphql", "websocket"}, defaultRoute.Protocol),
			RequireAuth: authModeRequiresRouteAuth(service.AuthMode),
			AuthPlugin:  defaultRoute.AuthPlugin,
			Timeout:     promptString(reader, "  Route timeout", defaultRoute.Timeout),
			StripPath:   promptYesNo(reader, "  Strip base path before proxying", defaultRoute.StripPath),
		}
		if authModeUsesServiceIdentity(service.AuthMode) {
			route.Scopes = promptCSV(reader, "  Route scopes", defaultRoute.Scopes)
		}

		route.EnableCORS = promptYesNo(reader, "  Enable CORS on this route", defaultRoute.EnableCORS)
		if route.EnableCORS {
			route.CORSOrigins = promptCSV(reader, "  Allowed CORS origins", defaultRoute.CORSOrigins)
		}

		route.EnableRateLimit = promptYesNo(reader, "  Enable rate limiting on this route", defaultRoute.EnableRateLimit)
		if route.EnableRateLimit {
			route.RateLimitRPS = promptFloat(reader, "  Requests per second", defaultRoute.RateLimitRPS)
			route.RateLimitBurst = promptInt(reader, "  Burst", defaultRoute.RateLimitBurst)
		}
		route.EnableConcurrencyLimit = promptYesNo(reader, "  Enable concurrency limit on this route", defaultRoute.EnableConcurrencyLimit)
		if route.EnableConcurrencyLimit {
			route.ConcurrencyMaxInFlight = promptInt(reader, "  Max in-flight requests", defaultRoute.ConcurrencyMaxInFlight)
			route.ConcurrencyQueueTimeout = promptString(reader, "  Queue timeout", defaultRoute.ConcurrencyQueueTimeout)
			route.ConcurrencyMaxQueueDepth = promptInt(reader, "  Max queue depth", defaultRoute.ConcurrencyMaxQueueDepth)
		}

		routes = append(routes, route)
		routeIndex++
		if !promptYesNo(reader, "  Add another route to this service", false) {
			break
		}
		defaultRoute = generatedRouteAnswers{
			Path:                     fmt.Sprintf("/route-%d", routeIndex),
			Methods:                  []string{"GET"},
			Protocol:                 defaultRoute.Protocol,
			RequireAuth:              authModeRequiresRouteAuth(service.AuthMode),
			AuthPlugin:               defaultRoute.AuthPlugin,
			Scopes:                   append([]string(nil), defaultRoute.Scopes...),
			Timeout:                  defaultRoute.Timeout,
			StripPath:                defaultRoute.StripPath,
			EnableCORS:               defaultRoute.EnableCORS,
			CORSOrigins:              append([]string(nil), defaultRoute.CORSOrigins...),
			EnableRateLimit:          defaultRoute.EnableRateLimit,
			RateLimitRPS:             defaultRoute.RateLimitRPS,
			RateLimitBurst:           defaultRoute.RateLimitBurst,
			EnableConcurrencyLimit:   defaultRoute.EnableConcurrencyLimit,
			ConcurrencyMaxInFlight:   defaultRoute.ConcurrencyMaxInFlight,
			ConcurrencyQueueTimeout:  defaultRoute.ConcurrencyQueueTimeout,
			ConcurrencyMaxQueueDepth: defaultRoute.ConcurrencyMaxQueueDepth,
		}
	}

	return routes
}
