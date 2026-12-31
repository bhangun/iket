package api_client

import (
	"fmt"
	"os"
	"strings"
)

// BasicAuthEnvStatus describes how admin Basic Auth credentials were resolved
// from environment variables without exposing the credential values.
type BasicAuthEnvStatus struct {
	Configured      bool
	ContextSpecific bool
	UserKey         string
	PasswordKey     string
	MissingUser     bool
	MissingPassword bool
	EmptyUser       bool
}

// BasicAuthEnvCredentials contains admin Basic Auth credentials resolved from
// environment variables. Do not persist these values.
type BasicAuthEnvCredentials struct {
	Username string
	Password string
}

// BasicAuthCredentialsFromEnv resolves admin Basic Auth credentials using the
// same global and context-specific environment variable names as the iket CLI.
// Global keys are IKET_ADMIN_USER / IKET_ADMIN_PASSWORD. For a context such as
// "remote-prod", context-specific overrides are IKET_ADMIN_USER_REMOTE_PROD /
// IKET_ADMIN_PASSWORD_REMOTE_PROD.
func BasicAuthCredentialsFromEnv(contextName string) (BasicAuthEnvCredentials, BasicAuthEnvStatus, error) {
	status, err := BasicAuthEnvStatusFromEnv(contextName)
	if err != nil || !status.Configured {
		return BasicAuthEnvCredentials{}, status, err
	}
	user, _ := os.LookupEnv(status.UserKey)
	password, _ := os.LookupEnv(status.PasswordKey)
	return BasicAuthEnvCredentials{
		Username: strings.TrimSpace(user),
		Password: password,
	}, status, nil
}

// BasicAuthEnvStatusLine returns a safe human-readable status string for admin
// Basic Auth env vars. It includes env var names only, never credential values.
func BasicAuthEnvStatusLine(contextName string) (string, error) {
	status, err := BasicAuthEnvStatusFromEnv(contextName)
	if err != nil {
		return fmt.Sprintf("Admin Basic Auth: incomplete (%v)", err), err
	}
	if status.Configured {
		scope := "global"
		if status.ContextSpecific {
			scope = "context-specific"
		}
		return fmt.Sprintf("Admin Basic Auth: configured via %s / %s (%s)", status.UserKey, status.PasswordKey, scope), nil
	}

	hint := "set IKET_ADMIN_USER / IKET_ADMIN_PASSWORD"
	if suffix := BasicAuthEnvSuffix(contextName); suffix != "" {
		hint += fmt.Sprintf(" or IKET_ADMIN_USER_%s / IKET_ADMIN_PASSWORD_%s", suffix, suffix)
	}
	return fmt.Sprintf("Admin Basic Auth: not configured (%s if required)", hint), nil
}

// BasicAuthEnvStatusFromEnv reports whether admin Basic Auth env vars are
// absent, complete, or incomplete for a CLI context.
func BasicAuthEnvStatusFromEnv(contextName string) (BasicAuthEnvStatus, error) {
	status := BasicAuthEnvKeys(contextName)
	user, userSet := os.LookupEnv(status.UserKey)
	_, passwordSet := os.LookupEnv(status.PasswordKey)
	user = strings.TrimSpace(user)

	switch {
	case !userSet && !passwordSet:
		return status, nil
	case userSet && passwordSet && user != "":
		status.Configured = true
		return status, nil
	case userSet && !passwordSet:
		status.MissingPassword = true
		return status, fmt.Errorf("%s is set but %s is missing", status.UserKey, status.PasswordKey)
	case !userSet && passwordSet:
		status.MissingUser = true
		return status, fmt.Errorf("%s is set but %s is missing", status.PasswordKey, status.UserKey)
	default:
		status.EmptyUser = true
		return status, fmt.Errorf("%s must not be empty when %s is set", status.UserKey, status.PasswordKey)
	}
}

// BasicAuthEnvKeys returns the env var pair selected for a context. A
// context-specific pair wins when either scoped key is present.
func BasicAuthEnvKeys(contextName string) BasicAuthEnvStatus {
	status := BasicAuthEnvStatus{
		UserKey:     "IKET_ADMIN_USER",
		PasswordKey: "IKET_ADMIN_PASSWORD",
	}
	if suffix := BasicAuthEnvSuffix(contextName); suffix != "" {
		contextUserKey := status.UserKey + "_" + suffix
		contextPasswordKey := status.PasswordKey + "_" + suffix
		if _, ok := os.LookupEnv(contextUserKey); ok {
			status.UserKey = contextUserKey
			status.PasswordKey = contextPasswordKey
			status.ContextSpecific = true
		} else if _, ok := os.LookupEnv(contextPasswordKey); ok {
			status.UserKey = contextUserKey
			status.PasswordKey = contextPasswordKey
			status.ContextSpecific = true
		}
	}
	return status
}

// BasicAuthEnvSuffix converts a CLI context name into the suffix used by
// context-specific admin Basic Auth env vars.
func BasicAuthEnvSuffix(contextName string) string {
	name := strings.TrimSpace(contextName)
	if name == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}
