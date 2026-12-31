package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/api_client"
	"github.com/spf13/cobra"
)

type enrollmentBundle struct {
	Token             string `json:"token"`
	ServerURL         string `json:"server_url"`
	EnrollURL         string `json:"enroll_url"`
	ClientCN          string `json:"client_cn"`
	CAPEM             string `json:"ca_pem"`
	ExpiresAt         string `json:"expires_at"`
	InstanceID        string `json:"instance_id"`
	ServerFingerprint string `json:"server_fingerprint"`
}

func initEnrollCmd(rootCmd *cobra.Command) {
	enrollCmd := &cobra.Command{
		Use:   "enroll",
		Short: "Bootstrap direct admin access with a one-time enrollment token",
	}

	var (
		tokenName      string
		tokenTTL       int
		tokenServerURL string
		tokenEnrollURL string
		tokenClientCN  string
		tokenOutput    string
		tokenOverwrite bool
		tokenPrint     bool
	)
	createTokenCmd := &cobra.Command{
		Use:   "create-token",
		Short: "Create a short-lived enrollment token using the current admin context",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, ctx, err := loadAPIClientFromCurrentContext()
			if err != nil {
				return err
			}

			if strings.TrimSpace(tokenServerURL) == "" {
				tokenServerURL = ctx.ServerURL
			}
			if strings.TrimSpace(tokenEnrollURL) == "" {
				tokenEnrollURL = inferEnrollURL(ctx.ServerURL)
			}
			if err := preflightEnrollmentTokenOutputFile(tokenOutput, tokenOverwrite); err != nil {
				return err
			}

			tokenBundle, err := client.CreateEnrollmentToken(cmd.Context(), api_client.CreateEnrollmentTokenRequest{
				Name:       tokenName,
				TTLMinutes: tokenTTL,
				ServerURL:  tokenServerURL,
				EnrollURL:  tokenEnrollURL,
				ClientCN:   tokenClientCN,
			})
			if err != nil {
				return err
			}
			resp, err := enrollmentTokenBundleOutput(tokenBundle)
			if err != nil {
				return err
			}

			if tokenOutput != "" {
				var payload interface{}
				if err := json.Unmarshal(resp, &payload); err != nil {
					return err
				}
				data, err := json.MarshalIndent(payload, "", "  ")
				if err != nil {
					return err
				}
				if err := writeEnrollmentTokenOutputFile(tokenOutput, data, tokenOverwrite); err != nil {
					return err
				}
				fmt.Printf("Enrollment token saved to %s\n", tokenOutput)
			}
			if shouldPrintEnrollmentTokenBundle(tokenOutput, tokenPrint) {
				printResponse(resp)
			}
			return nil
		},
	}
	createTokenCmd.Flags().StringVar(&tokenName, "name", "laptop-admin", "Friendly name for the enrollment token")
	createTokenCmd.Flags().IntVar(&tokenTTL, "ttl-minutes", 15, "Token lifetime in minutes")
	createTokenCmd.Flags().StringVar(&tokenServerURL, "server-url", "", "Server URL to embed in the token bundle")
	createTokenCmd.Flags().StringVar(&tokenEnrollURL, "enroll-url", "", "Enrollment URL to embed in the token bundle")
	createTokenCmd.Flags().StringVar(&tokenClientCN, "client-cn", "", "Common name to use for the issued client certificate")
	createTokenCmd.Flags().StringVar(&tokenOutput, "out", "", "Write the token bundle JSON to a file")
	createTokenCmd.Flags().BoolVar(&tokenOverwrite, "out-overwrite", false, "Replace an existing token output file")
	createTokenCmd.Flags().BoolVar(&tokenPrint, "print-token", false, "Also print the full token bundle to stdout when --out is set")

	listTokensCmd := &cobra.Command{
		Use:   "list-tokens",
		Short: "List active and historical enrollment tokens",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, _, err := loadAPIClientFromCurrentContext()
			if err != nil {
				return err
			}
			tokens, err := client.ListEnrollmentTokens(cmd.Context())
			if err != nil {
				return err
			}
			resp, err := enrollmentTokenListOutput(tokens)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	revokeTokenCmd := &cobra.Command{
		Use:   "revoke-token [id]",
		Short: "Revoke an enrollment token by id",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			client, _, err := loadAPIClientFromCurrentContext()
			if err != nil {
				return err
			}
			revoked, err := client.RevokeEnrollmentToken(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			resp, err := revokeEnrollmentTokenOutput(revoked)
			if err != nil {
				return err
			}
			printResponse(resp)
			return nil
		},
	}

	var (
		useContextName                       string
		useToken                             string
		useTokenFile                         string
		useServerURL                         string
		useEnrollURL                         string
		useActivate                          bool
		useOverwrite                         bool
		useAllowInsecureTokenFilePermissions bool
	)
	useCmd := &cobra.Command{
		Use:   "use",
		Short: "Redeem an enrollment token and create a local CLI context",
		RunE: func(cmd *cobra.Command, args []string) error {
			bundle, err := loadEnrollmentBundle(useToken, useTokenFile, useAllowInsecureTokenFilePermissions)
			if err != nil {
				return err
			}
			bundle = completeEnrollmentBundleURLs(bundle, useServerURL, useEnrollURL)
			if err := validateEnrollmentBundleForUse(bundle); err != nil {
				return err
			}
			ctx, err := enrollAndInstallCLIContext(cmd.Context(), bundle, useContextName, useActivate, useOverwrite)
			if err != nil {
				return err
			}
			if err := verifyCLIContextNamed(useContextName, ctx); err != nil {
				return fmt.Errorf("enrollment succeeded but gateway verification failed: %w", err)
			}

			fmt.Printf("Enrolled context %q\n", useContextName)
			fmt.Printf("Server URL: %s\n", ctx.ServerURL)
			if ctx.ServerFingerprint != "" {
				fmt.Printf("Server fingerprint: %s\n", ctx.ServerFingerprint)
			}
			return nil
		},
	}
	useCmd.Flags().StringVar(&useContextName, "name", "remote", "Context name to create")
	useCmd.Flags().StringVar(&useToken, "token", "", "Raw enrollment token")
	useCmd.Flags().StringVar(&useTokenFile, "file", "", "Path to an enrollment token bundle JSON file")
	useCmd.Flags().StringVar(&useServerURL, "server-url", "", "Override the stored server URL")
	useCmd.Flags().StringVar(&useEnrollURL, "enroll-url", "", "Override the enrollment redemption URL")
	useCmd.Flags().BoolVar(&useActivate, "activate", true, "Set the enrolled context as the active context")
	useCmd.Flags().BoolVar(&useOverwrite, "overwrite", false, "Replace an existing context and enrolled material")
	useCmd.Flags().BoolVar(&useAllowInsecureTokenFilePermissions, "allow-insecure-token-file-permissions", false, "Allow group/world-readable enrollment token bundle files")

	enrollCmd.AddCommand(createTokenCmd, listTokensCmd, revokeTokenCmd, useCmd)
	rootCmd.AddCommand(enrollCmd)
}

func enrollmentTokenBundleOutput(bundle api_client.EnrollmentTokenBundle) ([]byte, error) {
	return json.Marshal(struct {
		Success bool                             `json:"success"`
		Data    api_client.EnrollmentTokenBundle `json:"data"`
	}{
		Success: true,
		Data:    bundle,
	})
}

func shouldPrintEnrollmentTokenBundle(outputPath string, printToken bool) bool {
	return strings.TrimSpace(outputPath) == "" || printToken
}

func preflightEnrollmentTokenOutputFile(path string, overwrite bool) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("enrollment token output directory %s is not a directory", dir)
	}
	targetInfo, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if targetInfo.IsDir() {
		return fmt.Errorf("enrollment token output file %s is a directory", path)
	}
	if !overwrite {
		return enrollmentTokenOutputExistsError(path)
	}
	return nil
}

func writeEnrollmentTokenOutputFile(path string, data []byte, overwrite bool) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("enrollment token output file is required")
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if overwrite {
		if err := os.Rename(tmpPath, path); err != nil {
			return err
		}
		removeTmp = false
		return os.Chmod(path, 0600)
	}
	if err := os.Link(tmpPath, path); err != nil {
		if os.IsExist(err) {
			return enrollmentTokenOutputExistsError(path)
		}
		return err
	}
	return os.Chmod(path, 0600)
}

func enrollmentTokenOutputExistsError(path string) error {
	return fmt.Errorf("%s already exists; re-run with --out-overwrite to replace it", path)
}

func enrollmentTokenListOutput(tokens api_client.EnrollmentTokenList) ([]byte, error) {
	return json.Marshal(tokens)
}

func revokeEnrollmentTokenOutput(resp api_client.RevokeEnrollmentTokenResponse) ([]byte, error) {
	return json.Marshal(struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}{
		Success: resp.Success,
		Message: resp.Message,
		Data: struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}{
			ID:   resp.ID,
			Name: resp.Name,
		},
	})
}

func loadAPIClientFromCurrentContext() (*APIClient, Context, error) {
	cfg, err := loadCLIConfig()
	if err != nil {
		return nil, Context{}, err
	}
	ctx := cfg.GetCurrentContext()
	client, err := NewAPIClientForNamedContext(cfg.CurrentContext, ctx)
	if err != nil {
		return nil, Context{}, err
	}
	if err := verifyAPIClientContextIdentity(ctx, client); err != nil {
		return nil, Context{}, fmt.Errorf("failed to verify CLI context identity: %w", err)
	}
	return client, ctx, nil
}

func inferEnrollURL(serverURL string) string {
	return api_client.InferEnrollmentURL(serverURL)
}

func loadEnrollmentBundle(rawToken, tokenFile string, allowInsecureFilePermissions bool) (enrollmentBundle, error) {
	if strings.TrimSpace(rawToken) != "" && strings.TrimSpace(tokenFile) != "" {
		return enrollmentBundle{}, fmt.Errorf("--token and --file cannot be combined")
	}
	if strings.TrimSpace(tokenFile) != "" {
		bundle, err := api_client.ReadEnrollmentTokenBundleWithOptions(tokenFile, api_client.ReadEnrollmentTokenBundleOptions{
			AllowInsecureFilePermissions: allowInsecureFilePermissions,
		})
		if err != nil {
			return enrollmentBundle{}, err
		}
		return enrollmentBundleFromSDK(bundle), nil
	}
	if strings.TrimSpace(rawToken) == "" {
		return enrollmentBundle{}, fmt.Errorf("either --token or --file is required")
	}
	return enrollmentBundle{Token: strings.TrimSpace(rawToken)}, nil
}

func completeEnrollmentBundleURLs(bundle enrollmentBundle, serverURLOverride string, enrollURLOverride string) enrollmentBundle {
	if serverURL := strings.TrimSpace(serverURLOverride); serverURL != "" {
		bundle.ServerURL = serverURL
	}
	if enrollURL := strings.TrimSpace(enrollURLOverride); enrollURL != "" {
		bundle.EnrollURL = enrollURL
	} else if strings.TrimSpace(bundle.EnrollURL) == "" && strings.TrimSpace(bundle.ServerURL) != "" {
		bundle.EnrollURL = inferEnrollURL(bundle.ServerURL)
	}
	bundle.ServerURL = strings.TrimSpace(bundle.ServerURL)
	bundle.EnrollURL = strings.TrimSpace(bundle.EnrollURL)
	return bundle
}

func validateEnrollmentBundleForUse(bundle enrollmentBundle) error {
	if _, err := api_client.ValidateEnrollmentTokenBundle(enrollmentBundleToSDK(bundle)); err != nil {
		return err
	}
	if strings.TrimSpace(bundle.EnrollURL) == "" {
		return fmt.Errorf("enroll_url is required; pass --file with enroll_url, --server-url to infer it, or --enroll-url explicitly")
	}
	if strings.TrimSpace(bundle.ServerURL) == "" {
		return fmt.Errorf("server_url is required before redeeming an enrollment token for a CLI context; pass --server-url or use a token bundle with server_url")
	}
	return nil
}

func enrollmentBundleFromSDK(bundle api_client.EnrollmentTokenBundle) enrollmentBundle {
	expiresAt := ""
	if !bundle.ExpiresAt.IsZero() {
		expiresAt = bundle.ExpiresAt.Format(time.RFC3339Nano)
	}
	return enrollmentBundle{
		Token:             bundle.Token,
		ServerURL:         bundle.ServerURL,
		EnrollURL:         bundle.EnrollURL,
		ClientCN:          bundle.ClientCN,
		CAPEM:             bundle.CAPEM,
		ExpiresAt:         expiresAt,
		InstanceID:        bundle.InstanceID,
		ServerFingerprint: bundle.ServerFingerprint,
	}
}

func enrollmentBundleToSDK(bundle enrollmentBundle) api_client.EnrollmentTokenBundle {
	return api_client.EnrollmentTokenBundle{
		Token:             bundle.Token,
		ServerURL:         bundle.ServerURL,
		EnrollURL:         bundle.EnrollURL,
		ClientCN:          bundle.ClientCN,
		CAPEM:             bundle.CAPEM,
		InstanceID:        bundle.InstanceID,
		ServerFingerprint: bundle.ServerFingerprint,
	}
}

func generateClientCSR(commonName string) (string, string, error) {
	csr, err := api_client.GenerateEnrollmentCSR(api_client.EnrollmentCSRRequest{
		CommonName: commonName,
	})
	if err != nil {
		return "", "", err
	}
	return csr.KeyPEM, csr.CSRPEM, nil
}

type enrollmentMaterial = api_client.EnrolledClientMaterial
type enrollmentRedeemResponse = api_client.EnrollmentRedeemResponse
type enrollmentRedeemResult = api_client.RedeemEnrollmentTokenBundleResult

func enrollWithBundle(ctx context.Context, bundle enrollmentBundle, contextName string) (enrollmentMaterial, error) {
	return api_client.EnrollWithTokenBundle(ctx, api_client.EnrollWithTokenBundleRequest{
		Bundle:     enrollmentBundleToSDK(bundle),
		CommonName: firstNonEmptyString(bundle.ClientCN, contextName),
	})
}

func installEnrolledCLIContext(name string, material enrollmentMaterial, serverURL string, activate bool) (Context, error) {
	installed, err := api_client.InstallEnrolledCLIContext(api_client.InstallEnrolledCLIContextRequest{
		Name:      name,
		Material:  material,
		ServerURL: serverURL,
		Activate:  activate,
		Overwrite: true,
	})
	if err != nil {
		return Context{}, err
	}
	return contextFromSDKCLIContext(installed.Context), nil
}

func enrollAndInstallCLIContext(ctx context.Context, bundle enrollmentBundle, contextName string, activate bool, overwrite bool) (Context, error) {
	installed, err := api_client.EnrollAndInstallCLIContext(ctx, api_client.EnrollAndInstallCLIContextRequest{
		Bundle:    enrollmentBundleToSDK(bundle),
		Name:      contextName,
		ServerURL: bundle.ServerURL,
		Activate:  activate,
		Overwrite: overwrite,
	})
	if err != nil {
		return Context{}, err
	}
	return contextFromSDKCLIContext(installed.Context), nil
}

func contextFromSDKCLIContext(ctx api_client.CLIContext) Context {
	return Context{
		ServerURL:         ctx.ServerURL,
		CertFile:          ctx.CertFile,
		KeyFile:           ctx.KeyFile,
		CAFile:            ctx.CAFile,
		SkipVerify:        ctx.SkipVerify,
		Strict:            ctx.Strict,
		InstanceID:        ctx.InstanceID,
		ServerFingerprint: ctx.ServerFingerprint,
	}
}

func redeemEnrollment(ctx context.Context, bundle enrollmentBundle, csrPEM string) (enrollmentRedeemResult, error) {
	return api_client.RedeemEnrollmentTokenBundle(ctx, api_client.RedeemEnrollmentTokenBundleRequest{
		Bundle: enrollmentBundleToSDK(bundle),
		CSRPEM: csrPEM,
	})
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func enrollmentTrustMetadata(respData enrollmentRedeemResponse, bundle enrollmentBundle) (api_client.EnrollmentTrustMetadata, error) {
	return api_client.ResolveEnrollmentTrustMetadata(enrollmentBundleToSDK(bundle), respData)
}

func enrollmentServerFingerprint(respData enrollmentRedeemResponse, bundle enrollmentBundle) (string, error) {
	metadata, err := enrollmentTrustMetadata(respData, bundle)
	return metadata.ServerFingerprint, err
}

func enrollmentInstanceID(respData enrollmentRedeemResponse, bundle enrollmentBundle) (string, error) {
	metadata, err := enrollmentTrustMetadata(respData, bundle)
	return metadata.InstanceID, err
}
