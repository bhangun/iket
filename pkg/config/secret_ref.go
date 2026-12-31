package config

import (
	"errors"
	"os"
	"strings"
)

// ResolveSecretRef resolves a secret reference from supported sources.
// Supported prefixes:
// - env:NAME
// - file:/path/to/secret
// - literal:value
// Raw values without a prefix are returned as-is for backward compatibility.
func ResolveSecretRef(ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", nil
	}

	switch {
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimSpace(strings.TrimPrefix(ref, "env:"))
		if name == "" {
			return "", errors.New("empty env secret ref")
		}
		value := os.Getenv(name)
		if value == "" {
			return "", errors.New("secret env var is empty")
		}
		return value, nil
	case strings.HasPrefix(ref, "file:"):
		path := strings.TrimSpace(strings.TrimPrefix(ref, "file:"))
		if path == "" {
			return "", errors.New("empty file secret ref")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		value := strings.TrimSpace(string(data))
		if value == "" {
			return "", errors.New("secret file is empty")
		}
		return value, nil
	case strings.HasPrefix(ref, "literal:"):
		value := strings.TrimSpace(strings.TrimPrefix(ref, "literal:"))
		if value == "" {
			return "", errors.New("empty literal secret ref")
		}
		return value, nil
	default:
		return ref, nil
	}
}
