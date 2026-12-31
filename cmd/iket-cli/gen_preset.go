package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var supportedDockerPresetOverrideKeys = []string{
	"output-dir",
	"deployment-name",
	"image-name",
	"admin-password",
	"http-port",
	"https-port",
	"enrollment-port",
	"timezone",
	"systemd-name",
	"with-env",
	"with-systemd",
	"enable-basic-auth",
	"governance-preset",
	"api-key-header-name",
	"api-key-client-id",
	"api-key-client-name",
	"api-key-client-key",
	"api-key-client-group",
	"api-key-scopes",
	"jwt-algorithm",
	"jwt-secret",
	"jwt-public-key-file",
	"oauth2-introspect-url",
	"oauth2-client-id",
	"oauth2-client-secret",
	"server-names",
	"server-ips",
	"service-name",
	"service-host",
	"service-base-path",
	"route-path",
	"route-methods",
	"output-mode",
}

func newDefaultDockerWizardAnswers() dockerWizardAnswers {
	defaultTZ := "UTC"
	if tz := strings.TrimSpace(time.Now().Location().String()); tz != "" && tz != "Local" {
		defaultTZ = tz
	}

	return dockerWizardAnswers{
		OutputDir:           "./iket-docker",
		DeploymentName:      "iket",
		ImageName:           "bhangun/iket:latest",
		AdminPassword:       os.Getenv("IKET_ADMIN_PASSWORD"),
		HTTPPort:            "7100",
		HTTPSPort:           "8443",
		EnrollmentPort:      "9443",
		Timezone:            defaultTZ,
		UID:                 fmt.Sprintf("%d", os.Getuid()),
		GID:                 fmt.Sprintf("%d", os.Getgid()),
		WithEnv:             true,
		WithSystemd:         false,
		SystemdName:         "iket-docker.service",
		ServerNames:         []string{"localhost", "iket"},
		ServerIPs:           []string{"127.0.0.1"},
		EnableBasicAuth:     false,
		GovernancePreset:    "standard",
		ServiceName:         "Example Service",
		ServiceHost:         "http://localhost:9000/api",
		ServiceBasePath:     "/example",
		RoutePath:           "/hello",
		RouteMethods:        []string{"GET"},
		AuthMode:            "public",
		APIKeyHeaderName:    "X-API-Key",
		APIKeyClientID:      "starter-client",
		APIKeyClientName:    "Starter Client",
		APIKeyClientKey:     "replace-me-with-a-secret",
		APIKeyClientGroup:   "default",
		APIKeyScopes:        []string{"read"},
		JWTAlgorithm:        "HS256",
		JWTSecret:           "replace-me-jwt-secret",
		JWTPublicKeyFile:    "/app/certs/jwt-public.pem",
		OAuth2IntrospectURL: "https://auth.example.com/oauth2/introspect",
		OAuth2ClientID:      "iket-gateway",
		OAuth2ClientSecret:  "replace-me-oauth-secret",
		EnableCORS:          false,
		CORSOrigins:         []string{"*"},
		EnableRateLimit:     false,
		RateLimitRPS:        10,
		RateLimitBurst:      20,
		OutputMode:          "write",
	}
}

func loadDockerWizardPreset(path string) (dockerWizardAnswers, error) {
	answers := newDefaultDockerWizardAnswers()
	resolvedPath, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return dockerWizardAnswers{}, err
	}
	data, err := os.ReadFile(resolvedPath)
	if err != nil {
		return dockerWizardAnswers{}, err
	}
	if err := yaml.Unmarshal(data, &answers); err != nil {
		return dockerWizardAnswers{}, fmt.Errorf("parse preset %s: %w", resolvedPath, err)
	}
	answers.OutputMode = normalizeOutputMode(answers.OutputMode)
	answers.DeploymentName = normalizeDeploymentName(answers.DeploymentName)
	answers.SystemdName = normalizeSystemdName(answers.SystemdName, "docker")
	return answers, nil
}

func saveDockerWizardPreset(path string, answers dockerWizardAnswers) error {
	resolvedPath, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(resolvedPath), 0700); err != nil {
		return err
	}
	payload := answers
	payload.OutputMode = normalizeOutputMode(payload.OutputMode)
	payload.DeploymentName = normalizeDeploymentName(payload.DeploymentName)
	payload.SystemdName = normalizeSystemdName(payload.SystemdName, "docker")
	data, err := yaml.Marshal(payload)
	if err != nil {
		return err
	}
	return writeScaffoldSecretFile(resolvedPath, data)
}

func formatDockerWizardPresetYAML(answers dockerWizardAnswers) (string, error) {
	payload := answers
	payload.OutputMode = normalizeOutputMode(payload.OutputMode)
	payload.DeploymentName = normalizeDeploymentName(payload.DeploymentName)
	payload.SystemdName = normalizeSystemdName(payload.SystemdName, "docker")
	data, err := yaml.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func buildDockerWizardPresetTemplate(authMode string, includeExampleService bool) (dockerWizardAnswers, error) {
	answers := newDefaultDockerWizardAnswers()
	mode := strings.ToLower(strings.TrimSpace(authMode))
	if mode == "" {
		mode = answers.AuthMode
	}
	switch mode {
	case "public", "apikey", "jwt", "oauth2":
		answers.AuthMode = mode
	default:
		return dockerWizardAnswers{}, fmt.Errorf("unsupported auth mode %q; choose public, apikey, jwt, or oauth2", authMode)
	}
	if includeExampleService {
		answers.Services = []generatedServiceAnswers{defaultGeneratedService(answers)}
		answers.Services[0].Routes = []generatedRouteAnswers{defaultGeneratedRoute(answers, answers.AuthMode)}
	} else {
		answers.Services = nil
	}
	return answers, nil
}

func writeDockerWizardPresetTemplate(path string, stdoutMode bool, authMode string, includeExampleService bool, overrides []string, envPrefix string) error {
	answers, err := buildDockerWizardPresetTemplate(authMode, includeExampleService)
	if err != nil {
		return err
	}
	envOverrides, err := collectDockerPresetEnvOverrides(envPrefix)
	if err != nil {
		return err
	}
	if err := applyDockerPresetOverrides(&answers, append(envOverrides, overrides...)); err != nil {
		return err
	}
	if includeExampleService {
		answers.Services = []generatedServiceAnswers{defaultGeneratedService(answers)}
		answers.Services[0].Routes = []generatedRouteAnswers{defaultGeneratedRoute(answers, answers.AuthMode)}
	}
	if err := validateDockerWizardAnswers(answers); err != nil {
		return err
	}
	if strings.TrimSpace(path) == "" || stdoutMode {
		text, err := formatDockerWizardPresetYAML(answers)
		if err != nil {
			return err
		}
		fmt.Print(text)
		return nil
	}
	if err := saveDockerWizardPreset(path, answers); err != nil {
		return err
	}
	fmt.Printf("Wrote Docker preset template to %s\n", strings.TrimSpace(path))
	return nil
}

func collectDockerPresetEnvOverrides(prefix string) ([]string, error) {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return nil, nil
	}
	overrides := make([]string, 0, len(supportedDockerPresetOverrideKeys))
	for _, key := range supportedDockerPresetOverrideKeys {
		envName := prefix + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(key))
		if value, ok := os.LookupEnv(envName); ok {
			overrides = append(overrides, key+"="+value)
		}
	}
	return overrides, nil
}

func applyDockerPresetOverrides(answers *dockerWizardAnswers, overrides []string) error {
	for _, override := range overrides {
		key, value, ok := strings.Cut(strings.TrimSpace(override), "=")
		if !ok {
			return fmt.Errorf("invalid preset override %q; expected key=value", override)
		}
		if err := applyDockerPresetOverride(answers, key, value); err != nil {
			return err
		}
	}
	return nil
}

func applyDockerPresetOverride(answers *dockerWizardAnswers, key string, value string) error {
	normalizedKey := normalizePresetOverrideKey(key)
	trimmedValue := strings.TrimSpace(value)

	switch normalizedKey {
	case "outputdir":
		answers.OutputDir = trimmedValue
	case "deploymentname":
		answers.DeploymentName = normalizeDeploymentName(trimmedValue)
	case "imagename":
		answers.ImageName = trimmedValue
	case "adminpassword":
		answers.AdminPassword = trimmedValue
	case "httpport":
		answers.HTTPPort = trimmedValue
	case "httpsport":
		answers.HTTPSPort = trimmedValue
	case "enrollmentport":
		answers.EnrollmentPort = trimmedValue
	case "timezone":
		answers.Timezone = trimmedValue
	case "systemdname":
		answers.SystemdName = trimmedValue
	case "withenv":
		parsed, err := parseBoolOverride(trimmedValue)
		if err != nil {
			return fmt.Errorf("override %q: %w", key, err)
		}
		answers.WithEnv = parsed
	case "withsystemd":
		parsed, err := parseBoolOverride(trimmedValue)
		if err != nil {
			return fmt.Errorf("override %q: %w", key, err)
		}
		answers.WithSystemd = parsed
	case "enablebasicauth":
		parsed, err := parseBoolOverride(trimmedValue)
		if err != nil {
			return fmt.Errorf("override %q: %w", key, err)
		}
		answers.EnableBasicAuth = parsed
	case "governancepreset":
		answers.GovernancePreset = strings.ToLower(trimmedValue)
	case "apikeyheadername":
		answers.APIKeyHeaderName = trimmedValue
	case "apikeyclientid":
		answers.APIKeyClientID = trimmedValue
	case "apikeyclientname":
		answers.APIKeyClientName = trimmedValue
	case "apikeyclientkey":
		answers.APIKeyClientKey = trimmedValue
	case "apikeyclientgroup":
		answers.APIKeyClientGroup = trimmedValue
	case "apikeyscopes":
		answers.APIKeyScopes = splitCSVOverride(trimmedValue)
	case "jwtalgorithm":
		answers.JWTAlgorithm = strings.ToUpper(trimmedValue)
	case "jwtsecret":
		answers.JWTSecret = trimmedValue
	case "jwtpublickeyfile":
		answers.JWTPublicKeyFile = trimmedValue
	case "oauth2introspecturl":
		answers.OAuth2IntrospectURL = trimmedValue
	case "oauth2clientid":
		answers.OAuth2ClientID = trimmedValue
	case "oauth2clientsecret":
		answers.OAuth2ClientSecret = trimmedValue
	case "servernames":
		answers.ServerNames = splitCSVOverride(trimmedValue)
	case "serverips":
		answers.ServerIPs = splitCSVOverride(trimmedValue)
	case "servicename":
		answers.ServiceName = trimmedValue
	case "servicehost":
		answers.ServiceHost = trimmedValue
	case "servicebasepath":
		answers.ServiceBasePath = normalizePath(trimmedValue, true)
	case "routepath":
		answers.RoutePath = normalizePath(trimmedValue, true)
	case "routemethods":
		answers.RouteMethods = splitCSVOverrideUpper(trimmedValue)
	case "outputmode":
		answers.OutputMode = normalizeOutputMode(trimmedValue)
	default:
		return fmt.Errorf("unsupported preset override key %q", key)
	}
	return nil
}

func normalizePresetOverrideKey(key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	key = strings.NewReplacer("-", "", "_", "", ".", "", " ", "").Replace(key)
	return key
}

func parseBoolOverride(value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "y", "on":
		return true, nil
	case "false", "0", "no", "n", "off":
		return false, nil
	default:
		return false, fmt.Errorf("expected boolean value, got %q", value)
	}
}

func splitCSVOverride(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func splitCSVOverrideUpper(value string) []string {
	parts := splitCSVOverride(value)
	for idx := range parts {
		parts[idx] = strings.ToUpper(parts[idx])
	}
	return parts
}

func inspectDockerWizardPreset(path string) error {
	answers, err := loadDockerWizardPreset(path)
	if err != nil {
		return err
	}
	fmt.Printf("Preset: %s\n", strings.TrimSpace(path))
	fmt.Println("------------------")
	fmt.Print(formatAdvancedDockerSummary(answers))
	return nil
}
