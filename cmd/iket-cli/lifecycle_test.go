package main

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestShouldSkipCLIInitialization(t *testing.T) {
	skipped := []string{"cert", "setup", "context", "enroll", "server", "docker", "simulate", "test", "gen"}
	for _, name := range skipped {
		t.Run(name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "iket"}
			cmd.AddCommand(&cobra.Command{Use: name})
			if !shouldSkipCLIInitialization(cmd.Commands()[0]) {
				t.Fatalf("expected %q to skip CLI initialization", name)
			}
		})
	}
}

func TestShouldNotSkipCLIInitializationForAPICommands(t *testing.T) {
	for _, name := range []string{"gateway", "service", "route", "plugin", "client", "config"} {
		t.Run(name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "iket"}
			cmd.AddCommand(&cobra.Command{Use: name})
			if shouldSkipCLIInitialization(cmd.Commands()[0]) {
				t.Fatalf("did not expect %q to skip CLI initialization", name)
			}
		})
	}
}
