package main

import (
	"strings"
	"testing"
)

func TestResolveServerScaffoldOptions(t *testing.T) {
	t.Setenv("IKET_ADMIN_PASSWORD", "environment-admin-secret")

	t.Run("Docker with environment file generates database secret", func(t *testing.T) {
		options, err := resolveServerScaffoldOptions(serverScaffoldOptions{
			adminPassword: "unused",
			withEnv:       true,
		}, "docker", false)
		if err != nil {
			t.Fatalf("resolve options: %v", err)
		}
		if options.adminPassword != "environment-admin-secret" {
			t.Fatalf("expected environment admin password, got %q", options.adminPassword)
		}
		if len(options.databasePassword) < 32 {
			t.Fatalf("expected generated database secret, got length %d", len(options.databasePassword))
		}
	})

	t.Run("host mode does not generate Docker database secret", func(t *testing.T) {
		options, err := resolveServerScaffoldOptions(serverScaffoldOptions{
			adminPassword: "unused",
			withEnv:       true,
		}, "host", false)
		if err != nil {
			t.Fatalf("resolve options: %v", err)
		}
		if options.databasePassword != "" {
			t.Fatalf("expected no Docker database secret, got %q", options.databasePassword)
		}
	})

	t.Run("Docker without environment file does not generate database secret", func(t *testing.T) {
		options, err := resolveServerScaffoldOptions(serverScaffoldOptions{
			adminPassword: "unused",
			withEnv:       false,
		}, "docker", false)
		if err != nil {
			t.Fatalf("resolve options: %v", err)
		}
		if options.databasePassword != "" {
			t.Fatalf("expected no database secret without env file, got %q", options.databasePassword)
		}
	})

	t.Run("explicit admin password takes precedence", func(t *testing.T) {
		options, err := resolveServerScaffoldOptions(serverScaffoldOptions{
			adminPassword: "explicit-admin-secret",
		}, "host", true)
		if err != nil {
			t.Fatalf("resolve options: %v", err)
		}
		if options.adminPassword != "explicit-admin-secret" {
			t.Fatalf("expected explicit admin password, got %q", options.adminPassword)
		}
	})

	t.Run("invalid admin password is rejected", func(t *testing.T) {
		_, err := resolveServerScaffoldOptions(serverScaffoldOptions{
			adminPassword: "short",
		}, "host", true)
		if err == nil || !strings.Contains(err.Error(), "password") {
			t.Fatalf("expected password validation error, got %v", err)
		}
	})
}
