package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/core/gateway"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/spf13/cobra"
)

func initSimulateCmd(rootCmd *cobra.Command) {
	var (
		simulateMethod    string
		simulateHeaders   []string
		simulateBucketKey string
		simulateJSON      bool
		simulateAll       bool
		simulateConfig    string
		simulateServices  string
		simulatePrincipal simulatePrincipalInput
	)

	simulateCmd := &cobra.Command{
		Use:     "simulate [url-or-path]",
		Aliases: []string{"test"},
		Short:   "Simulate how Iket would match and rewrite a request without calling the upstream",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			requestPath, originalInput, ignoredQuery, err := normalizeSimulateInput(args[0])
			if err != nil {
				return err
			}
			method := strings.ToUpper(simulateMethod)
			headers, err := parseSimulateHeaders(simulateHeaders)
			if err != nil {
				return err
			}
			principal, err := buildSamplePrincipal(simulatePrincipal)
			if err != nil {
				return err
			}
			bearerToken, err := readSampleBearerToken(simulatePrincipal)
			if err != nil {
				return err
			}

			result, err := loadSimulationResult(requestPath, method, headers, simulateBucketKey, principal, bearerToken, simulatePrincipal.LiveTokenIntrospection, simulateConfig, simulateServices)
			if err != nil {
				return err
			}

			if simulateJSON {
				data, err := json.MarshalIndent(result, "", "  ")
				if err != nil {
					return err
				}
				fmt.Println(string(data))
				return nil
			}

			return printSimulationResult(originalInput, ignoredQuery, *result, simulateAll)
		},
	}

	simulateCmd.Flags().StringVar(&simulateMethod, "method", http.MethodGet, "Request method to simulate")
	simulateCmd.Flags().StringSliceVar(&simulateHeaders, "header", nil, "Optional route-match header in Name:Value format; repeat as needed")
	simulateCmd.Flags().StringVar(&simulateBucketKey, "bucket-key", "", "Optional rollout bucket key for percent-gated routes")
	simulateCmd.Flags().BoolVar(&simulateJSON, "json", false, "Print the raw simulation response as JSON")
	simulateCmd.Flags().BoolVar(&simulateAll, "all", false, "Show all matched routes instead of only the selected best match")
	simulateCmd.Flags().StringVar(&simulateConfig, "config", "", "Simulate against a local config.yaml instead of the active context")
	simulateCmd.Flags().StringVar(&simulateServices, "services", "", "Optional local service.yaml to pair with --config")
	simulateCmd.Flags().StringVar(&simulatePrincipal.PrincipalFile, "principal-file", "", "Optional JSON file describing a sample principal for auth-aware simulation")
	simulateCmd.Flags().StringVar(&simulatePrincipal.BearerToken, "bearer-token", "", "Optional sample bearer token for local auth-aware simulation")
	simulateCmd.Flags().StringVar(&simulatePrincipal.BearerTokenFile, "bearer-token-file", "", "Optional file containing a sample bearer token for local auth-aware simulation")
	simulateCmd.Flags().BoolVar(&simulatePrincipal.LiveTokenIntrospection, "live-token-introspection", false, "Allow local --config simulation to call oauth2_introspection providers for opaque bearer tokens")
	simulateCmd.Flags().StringVar(&simulatePrincipal.Source, "principal-source", "", "Sample principal source such as jwt, oauth2, apikey, mtls, or basic_auth")
	simulateCmd.Flags().StringVar(&simulatePrincipal.Subject, "principal-subject", "", "Sample principal subject")
	simulateCmd.Flags().StringVar(&simulatePrincipal.Issuer, "principal-issuer", "", "Sample principal issuer")
	simulateCmd.Flags().StringVar(&simulatePrincipal.ClientID, "principal-client-id", "", "Sample principal client ID")
	simulateCmd.Flags().StringVar(&simulatePrincipal.Tenant, "principal-tenant", "", "Sample principal tenant attribute")
	simulateCmd.Flags().StringSliceVar(&simulatePrincipal.Roles, "role", nil, "Sample principal role; repeat as needed")
	simulateCmd.Flags().StringSliceVar(&simulatePrincipal.Groups, "group", nil, "Sample principal group; repeat as needed")
	simulateCmd.Flags().StringSliceVar(&simulatePrincipal.Scopes, "scope", nil, "Sample principal scope; repeat as needed")
	simulateCmd.Flags().StringSliceVar(&simulatePrincipal.Audience, "audience", nil, "Sample principal audience; repeat as needed")
	simulateCmd.Flags().StringSliceVar(&simulatePrincipal.Attributes, "attribute", nil, "Sample principal custom attribute in key=value form; repeat as needed")
	rootCmd.AddCommand(simulateCmd)
}

func loadSimulationResult(requestPath, method string, headers http.Header, bucketKey string, principal *authcontext.Principal, bearerToken string, liveTokenIntrospection bool, configPath, servicesPath string) (*simulateResponse, error) {
	if strings.TrimSpace(configPath) == "" && strings.TrimSpace(servicesPath) != "" {
		return nil, fmt.Errorf("--services requires --config")
	}
	if strings.TrimSpace(configPath) != "" {
		return simulateFromLocalFilesWithPrincipal(requestPath, method, headers, bucketKey, principal, bearerToken, liveTokenIntrospection, configPath, servicesPath)
	}
	if strings.TrimSpace(bearerToken) != "" {
		return nil, fmt.Errorf("--bearer-token and --bearer-token-file currently require --config to avoid leaking tokens through remote self-test query strings")
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to load CLI config: %w", err)
	}
	ctx := cfg.GetCurrentContext()
	client, err := NewAPIClientForNamedContext(cfg.CurrentContext, ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize API client: %w", err)
	}
	if err := verifyAPIClientContextIdentity(ctx, client); err != nil {
		return nil, fmt.Errorf("failed to verify CLI context identity: %w", err)
	}

	values := url.Values{}
	values.Set("path", requestPath)
	values.Set("method", method)
	if strings.TrimSpace(bucketKey) != "" {
		values.Set("bucket_key", strings.TrimSpace(bucketKey))
	}
	appendSamplePrincipalQuery(values, principal)
	for key, vals := range headers {
		for _, value := range vals {
			values.Add("header", key+":"+value)
		}
	}
	apiPath := "/api/v1/gateway/config/self-test?" + values.Encode()
	resp, err := client.Do("GET", apiPath, nil)
	if err != nil {
		return nil, err
	}
	var result simulateResponse
	if err := json.Unmarshal(resp, &result); err != nil {
		return nil, fmt.Errorf("failed to parse simulation response: %w", err)
	}
	return &result, nil
}

func simulateFromLocalFiles(requestPath, method string, headers http.Header, bucketKey string, configPath, servicesPath string) (*simulateResponse, error) {
	return simulateFromLocalFilesWithPrincipal(requestPath, method, headers, bucketKey, nil, "", false, configPath, servicesPath)
}

func simulateFromLocalFilesWithPrincipal(requestPath, method string, headers http.Header, bucketKey string, principal *authcontext.Principal, bearerToken string, liveTokenIntrospection bool, configPath, servicesPath string) (*simulateResponse, error) {
	logger := logging.NewLogger(false)
	defer logger.Sync()

	cfg, err := iketconfig.LoadConfig(configPath, servicesPath, logger)
	if err != nil {
		return nil, err
	}

	result, err := gateway.ExplainRouteSimulation(cfg, gateway.RouteSimulationOptions{
		Method:                method,
		Path:                  requestPath,
		Headers:               headers,
		BucketKey:             bucketKey,
		Principal:             principal,
		ConfigRuntimeBackends: true,
	})
	if err != nil {
		return nil, err
	}
	applySampleBearerTokenSimulation(cfg, result, bearerToken, liveTokenIntrospection)
	return result, nil
}

func applySampleBearerTokenSimulation(cfg *iketconfig.Config, result *simulateResponse, bearerToken string, liveTokenIntrospection bool) {
	if cfg == nil || result == nil || strings.TrimSpace(bearerToken) == "" {
		return
	}
	for i := range result.Routes {
		if !result.Routes[i].Matched {
			continue
		}
		route := result.Routes[i].Route
		derivedTokenPrincipal := gateway.DeriveSamplePrincipalForRoute(cfg, route, bearerToken, liveTokenIntrospection)
		effectivePrincipal := derivedTokenPrincipal.Principal
		if result.SamplePrincipal == nil && effectivePrincipal != nil {
			result.SamplePrincipal = summarizePrincipal(effectivePrincipal)
		}
		access := gateway.ExplainRouteAccessWithPrincipal(cfg, route, effectivePrincipal)
		result.Routes[i].AccessOutcome = access.Outcome
		result.Routes[i].AccessReason = access.Reason
		result.Routes[i].AccessStrategyName = access.StrategyName
		result.Routes[i].AccessStrategyType = access.StrategyType
		result.Routes[i].AccessAuthorizationPolicy = access.AuthorizationPolicy
		result.Routes[i].AccessRequirements = append([]string(nil), access.Requirements...)
		result.Routes[i].AccessNotes = append([]string(nil), access.Notes...)
		result.Routes[i].AccessAudit = access.Audit
		if len(derivedTokenPrincipal.Notes) > 0 {
			result.Routes[i].AccessNotes = append(result.Routes[i].AccessNotes, derivedTokenPrincipal.Notes...)
			if result.Routes[i].AccessAudit != nil {
				result.Routes[i].AccessAudit.Notes = append(append([]string(nil), result.Routes[i].AccessAudit.Notes...), derivedTokenPrincipal.Notes...)
			}
		}
	}
}

func normalizeSimulateInput(input string) (requestPath, originalInput, ignoredQuery string, err error) {
	originalInput = strings.TrimSpace(input)
	if originalInput == "" {
		return "", "", "", fmt.Errorf("url or path is required")
	}

	if strings.HasPrefix(originalInput, "http://") || strings.HasPrefix(originalInput, "https://") {
		parsed, parseErr := url.Parse(originalInput)
		if parseErr != nil {
			return "", "", "", parseErr
		}
		requestPath = parsed.EscapedPath()
		if requestPath == "" {
			requestPath = "/"
		}
		ignoredQuery = parsed.RawQuery
		return requestPath, originalInput, ignoredQuery, nil
	}

	requestPath = originalInput
	if !strings.HasPrefix(requestPath, "/") {
		requestPath = "/" + requestPath
	}
	return requestPath, originalInput, "", nil
}
