package main

import (
	"context"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/api_client"
	"github.com/spf13/cobra"
)

func TestSDKCLIEnrollmentCapabilityAlignment(t *testing.T) {
	root := &cobra.Command{Use: "iket"}
	initEnrollCmd(root)

	capabilities := []struct {
		name      string
		cliPath   string
		flags     []string
		verifySDK func(*testing.T)
	}{
		{
			name:    "create enrollment token",
			cliPath: "iket enroll create-token",
			flags: []string{
				"name",
				"ttl-minutes",
				"server-url",
				"enroll-url",
				"client-cn",
				"out",
				"out-overwrite",
				"print-token",
			},
			verifySDK: requireSDKCreateEnrollmentTokenCapability,
		},
		{
			name:      "list enrollment tokens",
			cliPath:   "iket enroll list-tokens",
			verifySDK: requireSDKListEnrollmentTokensCapability,
		},
		{
			name:      "revoke enrollment token",
			cliPath:   "iket enroll revoke-token",
			verifySDK: requireSDKRevokeEnrollmentTokenCapability,
		},
		{
			name:    "use enrollment token",
			cliPath: "iket enroll use",
			flags: []string{
				"name",
				"token",
				"file",
				"server-url",
				"enroll-url",
				"activate",
				"overwrite",
				"allow-insecure-token-file-permissions",
			},
			verifySDK: requireSDKUseEnrollmentTokenCapability,
		},
	}

	for _, capability := range capabilities {
		t.Run(capability.name, func(t *testing.T) {
			cmd := requireCLICommand(t, root, capability.cliPath)
			requireCLIFlags(t, cmd, capability.flags...)
			capability.verifySDK(t)
		})
	}
}

func TestSDKCLIContextCapabilityAlignment(t *testing.T) {
	root := &cobra.Command{Use: "iket"}
	initContextCmd(root)

	capabilities := []struct {
		name      string
		cliPath   string
		flags     []string
		verifySDK func(*testing.T)
	}{
		{
			name:      "list contexts",
			cliPath:   "iket context list",
			verifySDK: requireSDKListCLIContextsCapability,
		},
		{
			name:      "use context",
			cliPath:   "iket context use",
			verifySDK: requireSDKUseCLIContextCapability,
		},
		{
			name:      "test context",
			cliPath:   "iket context test",
			verifySDK: requireSDKTestCLIContextCapability,
		},
		{
			name:    "add context",
			cliPath: "iket context add",
			flags: []string{
				"url",
				"cert",
				"key",
				"ca",
				"cert-dir",
				"instance-id",
				"server-fingerprint",
				"skip-verify",
				"strict",
				"activate",
			},
			verifySDK: requireSDKAddCLIContextCapability,
		},
		{
			name:      "delete context",
			cliPath:   "iket context delete",
			verifySDK: requireSDKDeleteCLIContextCapability,
		},
	}

	for _, capability := range capabilities {
		t.Run(capability.name, func(t *testing.T) {
			cmd := requireCLICommand(t, root, capability.cliPath)
			requireCLIFlags(t, cmd, capability.flags...)
			capability.verifySDK(t)
		})
	}
}

func requireCLICommand(t *testing.T, root *cobra.Command, path string) *cobra.Command {
	t.Helper()
	parts := strings.Fields(path)
	if len(parts) == 0 || parts[0] != root.Name() {
		t.Fatalf("invalid command path %q for root %q", path, root.Name())
	}
	cmd, _, err := root.Find(parts[1:])
	if err != nil {
		t.Fatalf("find command %q: %v", path, err)
	}
	if cmd == nil || cmd.CommandPath() != path {
		got := "<nil>"
		if cmd != nil {
			got = cmd.CommandPath()
		}
		t.Fatalf("expected command %q, got %q", path, got)
	}
	return cmd
}

func requireCLIFlags(t *testing.T, cmd *cobra.Command, flags ...string) {
	t.Helper()
	for _, flag := range flags {
		if cmd.Flags().Lookup(flag) == nil {
			t.Fatalf("%s is missing --%s", cmd.CommandPath(), flag)
		}
	}
}

func requireSDKCreateEnrollmentTokenCapability(t *testing.T) {
	t.Helper()
	_ = api_client.CreateEnrollmentTokenRequest{
		Name:       "laptop-admin",
		TTLMinutes: 15,
		ServerURL:  "https://gateway.example.com:8443",
		EnrollURL:  "https://gateway.example.com:9443/api/v1/enroll",
		ClientCN:   "laptop-admin",
	}
	_ = api_client.EnrollmentTokenBundle{}
	var _ func(*api_client.Client, context.Context, api_client.CreateEnrollmentTokenRequest) (api_client.EnrollmentTokenBundle, error) = (*api_client.Client).CreateEnrollmentToken
}

func requireSDKListEnrollmentTokensCapability(t *testing.T) {
	t.Helper()
	_ = api_client.EnrollmentTokenList{}
	_ = api_client.EnrollmentTokenRecord{}
	var _ func(*api_client.Client, context.Context) (api_client.EnrollmentTokenList, error) = (*api_client.Client).ListEnrollmentTokens
}

func requireSDKRevokeEnrollmentTokenCapability(t *testing.T) {
	t.Helper()
	_ = api_client.RevokeEnrollmentTokenResponse{}
	var _ func(*api_client.Client, context.Context, string) (api_client.RevokeEnrollmentTokenResponse, error) = (*api_client.Client).RevokeEnrollmentToken
}

func requireSDKUseEnrollmentTokenCapability(t *testing.T) {
	t.Helper()
	_ = api_client.EnrollAndInstallCLIContextRequest{
		Name:      "remote",
		ServerURL: "https://gateway.example.com:8443",
		EnrollURL: "https://gateway.example.com:9443/api/v1/enroll",
		Activate:  true,
		Overwrite: true,
	}
	_ = api_client.EnrollAndInstallCLIContextFromTokenBundleFileRequest{
		Path:      "/tmp/token.json",
		Name:      "remote",
		ServerURL: "https://gateway.example.com:8443",
		EnrollURL: "https://gateway.example.com:9443/api/v1/enroll",
	}
	var _ func(string, api_client.ReadEnrollmentTokenBundleOptions) (api_client.EnrollmentTokenBundle, error) = api_client.ReadEnrollmentTokenBundleWithOptions
	var _ func(api_client.EnrollmentTokenBundle) (api_client.EnrollmentTokenBundle, error) = api_client.ValidateEnrollmentTokenBundle
	var _ func(context.Context, api_client.EnrollAndInstallCLIContextRequest) (api_client.EnrollAndInstallCLIContextResult, error) = api_client.EnrollAndInstallCLIContext
	var _ func(context.Context, api_client.EnrollAndInstallCLIContextFromTokenBundleFileRequest) (api_client.EnrollAndInstallCLIContextResult, error) = api_client.EnrollAndInstallCLIContextFromTokenBundleFile
	var _ func(context.Context, string) (*api_client.Client, error) = api_client.NewVerifiedFromCLIContext
}

func requireSDKListCLIContextsCapability(t *testing.T) {
	t.Helper()
	_ = api_client.CLIContextList{}
	_ = api_client.CLIContextListItem{}
	var _ func() (api_client.CLIContextList, error) = api_client.ListCLIContexts
}

func requireSDKUseCLIContextCapability(t *testing.T) {
	t.Helper()
	_ = api_client.UsedCLIContext{}
	var _ func(string) (api_client.UsedCLIContext, error) = api_client.UseCLIContext
}

func requireSDKTestCLIContextCapability(t *testing.T) {
	t.Helper()
	_ = api_client.CLIContextClientOptions{
		Name:            "prod",
		UseEnvOverrides: true,
		UseBasicAuthEnv: true,
	}
	var _ func(string) (api_client.CLIContext, error) = api_client.LoadCLIContext
	var _ func(string) (api_client.CLIContext, error) = api_client.LoadCLIContextWithEnvOverrides
	var _ func(context.Context, string) (*api_client.Client, error) = api_client.NewVerifiedFromCLIContext
	var _ func(context.Context, string) (*api_client.Client, error) = api_client.NewVerifiedFromCLIContextWithBasicAuthEnv
	var _ func(context.Context, string) (*api_client.Client, error) = api_client.NewVerifiedFromCLIContextWithEnvOverrides
	var _ func(context.Context, api_client.CLIContextClientOptions) (*api_client.Client, error) = api_client.NewVerifiedFromCLIContextOptions
}

func requireSDKAddCLIContextCapability(t *testing.T) {
	t.Helper()
	_ = api_client.SaveCLIContextRequest{
		Name:      "prod",
		Activate:  true,
		Overwrite: true,
		Context: api_client.CLIContext{
			ServerURL:         "https://gateway.example.com:8443",
			CAFile:            "/secure/ca.crt",
			CertFile:          "/secure/client.crt",
			KeyFile:           "/secure/client.key",
			SkipVerify:        true,
			Strict:            true,
			InstanceID:        "iket-prod",
			ServerFingerprint: "sha256:aabbcc",
		},
	}
	_ = api_client.SavedCLIContext{}
	_ = api_client.BasicAuthEnvStatus{}
	_ = api_client.BasicAuthEnvCredentials{}
	var _ func(api_client.SaveCLIContextRequest) (api_client.SavedCLIContext, error) = api_client.SaveCLIContext
	var _ func(string) (api_client.BasicAuthEnvCredentials, api_client.BasicAuthEnvStatus, error) = api_client.BasicAuthCredentialsFromEnv
	var _ func(string) (api_client.BasicAuthEnvStatus, error) = api_client.BasicAuthEnvStatusFromEnv
	var _ func(string) (string, error) = api_client.BasicAuthEnvStatusLine
	var _ func(string) string = api_client.BasicAuthEnvSuffix
	var _ func(string) (*api_client.Client, error) = api_client.NewFromCLIContextWithBasicAuthEnv
	var _ func(string) (*api_client.Client, error) = api_client.NewFromCLIContextWithEnvOverrides
	var _ func(api_client.CLIContextClientOptions) (*api_client.Client, error) = api_client.NewFromCLIContextOptions
}

func requireSDKDeleteCLIContextCapability(t *testing.T) {
	t.Helper()
	_ = api_client.DeletedCLIContext{}
	var _ func(string) (api_client.DeletedCLIContext, error) = api_client.DeleteCLIContext
}
