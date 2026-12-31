package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"unicode"
)

const minimumScaffoldAdminPasswordLength = 16

func resolveScaffoldAdminPassword(flagValue string, flagWasSet bool) (string, error) {
	password := os.Getenv("IKET_ADMIN_PASSWORD")
	if flagWasSet {
		password = flagValue
	}
	if strings.TrimSpace(password) == "" {
		return "", fmt.Errorf("an initial admin password is required; set IKET_ADMIN_PASSWORD or pass --admin-password")
	}
	if strings.EqualFold(strings.TrimSpace(password), "change-this-password") {
		return "", fmt.Errorf("the known insecure default password is not allowed")
	}
	if len(password) < minimumScaffoldAdminPasswordLength {
		return "", fmt.Errorf("initial admin password must be at least %d bytes", minimumScaffoldAdminPasswordLength)
	}
	for _, r := range password {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("initial admin password must not contain control characters")
		}
	}
	return password, nil
}

func quoteScaffoldYAMLString(value string) (string, error) {
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("YAML scalar must not contain control characters")
		}
	}
	return "'" + strings.ReplaceAll(value, "'", "''") + "'", nil
}

func generateScaffoldSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func writeScaffoldSecretFile(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}
