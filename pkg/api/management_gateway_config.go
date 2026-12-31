package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/core/authcontext"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/core/gateway"
)

type ConfigSelfTestRoute = gateway.RouteSimulationDecision
type ConfigSelfTestPrincipal = gateway.RouteSimulationPrincipal

func (api *ManagementAPI) getGatewayConfig(w http.ResponseWriter, r *http.Request) {
	api.mu.RLock()
	defer api.mu.RUnlock()

	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedError(coreerrors.CodeConfigNotAvailable, "Configuration not available", nil), http.StatusInternalServerError)
		return
	}

	redactedConfig, err := gateway.RedactedConfig(cfg)
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to redact configuration", err), http.StatusInternalServerError)
		return
	}

	api.writeJSON(w, redactedConfig)
}

func (api *ManagementAPI) selfTestGatewayConfig(w http.ResponseWriter, r *http.Request) {
	api.mu.RLock()
	defer api.mu.RUnlock()

	cfg := api.gateway.GetConfig()
	if cfg == nil {
		api.writeManagedError(w, managedError(coreerrors.CodeConfigNotAvailable, "Configuration not available", nil), http.StatusInternalServerError)
		return
	}

	samplePath := r.URL.Query().Get("path")
	if samplePath == "" {
		samplePath = "/example"
	}
	sampleMethod := strings.ToUpper(r.URL.Query().Get("method"))
	if sampleMethod == "" {
		sampleMethod = http.MethodGet
	}
	sampleHeaders, err := parseSelfTestHeaders(r.URL.Query()["header"])
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid self-test header", err), http.StatusBadRequest)
		return
	}
	bucketKey := strings.TrimSpace(r.URL.Query().Get("bucket_key"))
	samplePrincipal, err := parseSelfTestPrincipal(r)
	if err != nil {
		api.writeManagedError(w, managedValidationError("Invalid self-test principal", err), http.StatusBadRequest)
		return
	}

	simulation, err := gateway.ExplainRouteSimulation(cfg, gateway.RouteSimulationOptions{
		Method:          sampleMethod,
		Path:            samplePath,
		Headers:         sampleHeaders,
		BucketKey:       bucketKey,
		PolicyBucketKey: bucketKey,
		Principal:       samplePrincipal,
	})
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to simulate gateway configuration", err), http.StatusInternalServerError)
		return
	}
	api.applyRuntimeRouteSimulationState(simulation, bucketKey)

	api.writeJSON(w, map[string]interface{}{
		"sample_method":    sampleMethod,
		"sample_path":      samplePath,
		"sample_headers":   sampleHeaders,
		"bucket_key":       bucketKey,
		"sample_principal": simulation.SamplePrincipal,
		"routes":           simulation.Routes,
	})
}

func (api *ManagementAPI) applyRuntimeRouteSimulationState(simulation *gateway.RouteSimulationResult, bucketKey string) {
	if api == nil || api.gateway == nil || simulation == nil {
		return
	}
	for i := range simulation.Routes {
		if !simulation.Routes[i].Matched {
			continue
		}
		route := simulation.Routes[i].Route
		runtimeCandidates := api.gateway.ExplainRuntimeRouteBackendCandidates(route, bucketKey)
		if len(runtimeCandidates) > 0 {
			simulation.Routes[i].BackendCandidates = runtimeCandidates
		}
		runtimeBackend := api.gateway.ExplainRuntimeRouteBackend(route, bucketKey)
		if runtimeBackend == nil {
			continue
		}
		simulation.Routes[i].RuntimeBackendMode = runtimeBackend.Mode
		simulation.Routes[i].RuntimeBackendIndex = runtimeBackend.SelectedIndex
		simulation.Routes[i].RuntimeBackendHost = runtimeBackend.EffectiveHost
		simulation.Routes[i].RuntimeBackendURLPattern = runtimeBackend.URLPattern
		simulation.Routes[i].RuntimeBackendWeight = runtimeBackend.Weight
		simulation.Routes[i].RuntimeBackendCircuitState = runtimeBackend.CircuitState
		simulation.Routes[i].RuntimeBackendAvailable = runtimeBackend.Available
		simulation.Routes[i].RuntimeBackendFallbackFromPreferred = runtimeBackend.FallbackFromPreferred
		simulation.Routes[i].RuntimeBackendFallbackReason = runtimeBackend.FallbackReason
	}
}

func parseSelfTestHeaders(values []string) (http.Header, error) {
	headers := make(http.Header)
	for _, raw := range values {
		parts := strings.SplitN(raw, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid header %q: expected Name:Value", raw)
		}
		name := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if name == "" {
			return nil, fmt.Errorf("invalid header %q: header name is required", raw)
		}
		headers.Add(name, value)
	}
	return headers, nil
}

func parseSelfTestPrincipal(r *http.Request) (*authcontext.Principal, error) {
	query := r.URL.Query()
	principal := &authcontext.Principal{
		Source:   normalizeSelfTestPrincipalSource(query.Get("principal_source")),
		Subject:  strings.TrimSpace(query.Get("principal_subject")),
		Issuer:   strings.TrimSpace(query.Get("principal_issuer")),
		ClientID: strings.TrimSpace(query.Get("principal_client_id")),
		Roles:    trimSelfTestValues(query["principal_role"]),
		Groups:   trimSelfTestValues(query["principal_group"]),
		Scopes:   trimSelfTestValues(query["principal_scope"]),
		Audience: trimSelfTestValues(query["principal_audience"]),
	}
	tenant := strings.TrimSpace(query.Get("principal_tenant"))
	attributes, err := parseSelfTestPrincipalAttributes(query["principal_attribute"])
	if err != nil {
		return nil, err
	}
	if tenant != "" || len(attributes) > 0 {
		principal.Custom = attributes
		if principal.Custom == nil {
			principal.Custom = map[string]string{}
		}
		if tenant != "" {
			principal.Custom["tenant"] = tenant
		}
	}
	if principal.Source == "" &&
		principal.Subject == "" &&
		principal.Issuer == "" &&
		principal.ClientID == "" &&
		len(principal.Roles) == 0 &&
		len(principal.Groups) == 0 &&
		len(principal.Scopes) == 0 &&
		len(principal.Audience) == 0 &&
		len(principal.Custom) == 0 {
		return nil, nil
	}
	return principal, nil
}

func normalizeSelfTestPrincipalSource(source string) string {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "", "jwt", "oidc_jwt":
		return strings.ToLower(strings.TrimSpace(source))
	case "oauth2", "oauth2_introspection":
		return "oauth2"
	case "apikey", "api_key":
		return "apikey"
	case "mtls":
		return "mtls"
	case "basic", "basic_auth":
		return "basic_auth"
	default:
		return strings.ToLower(strings.TrimSpace(source))
	}
}

func parseSelfTestPrincipalAttributes(values []string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	attributes := make(map[string]string, len(values))
	for _, raw := range values {
		parts := strings.SplitN(raw, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid principal attribute %q: expected key=value", raw)
		}
		key := strings.TrimSpace(parts[0])
		if key == "" {
			return nil, fmt.Errorf("invalid principal attribute %q: key is required", raw)
		}
		attributes[key] = strings.TrimSpace(parts[1])
	}
	return attributes, nil
}

func trimSelfTestValues(values []string) []string {
	trimmed := make([]string, 0, len(values))
	for _, value := range values {
		if clean := strings.TrimSpace(value); clean != "" {
			trimmed = append(trimmed, clean)
		}
	}
	return trimmed
}

func (api *ManagementAPI) updateGatewayConfig(w http.ResponseWriter, r *http.Request) {
	strategy := r.URL.Query().Get("strategy")
	if strategy == "" {
		strategy = "replace"
	}
	dryRun := r.URL.Query().Get("dry_run") == "true"
	proposalOnly := r.URL.Query().Get("proposal") == "true"

	var input map[string]interface{}
	if err := decodeLimitedManagementJSONBody(w, r, maxGatewayConfigRequestBytes, &input); err != nil {
		api.writeManagedError(w, managementPayloadDecodeError(err, coreerrors.CodeValidationError, "Invalid configuration format"), http.StatusBadRequest)
		return
	}

	api.mu.Lock()
	defer api.mu.Unlock()

	currentCfg := api.gateway.GetConfig()
	if currentCfg == nil {
		api.writeManagedError(w, managedError(coreerrors.CodeConfigNotAvailable, "Configuration not available", nil), http.StatusInternalServerError)
		return
	}
	simCfg, err := buildGatewayConfigCandidate(currentCfg, strategy, input)
	if err != nil {
		if strategy == "merge" {
			api.writeManagedError(w, managedConfigError("Failed to merge configuration", err), http.StatusInternalServerError)
		} else {
			api.writeManagedError(w, managedValidationError("Invalid configuration", err), http.StatusBadRequest)
		}
		return
	}

	if err := simCfg.Validate(); err != nil {
		api.writeManagedError(w, managedError(coreerrors.CodeConfigInvalid, "Invalid configuration", err), http.StatusBadRequest)
		return
	}

	summary := configChangeSummary(currentCfg, simCfg)

	if dryRun {
		response := APIResponse{
			Success: true,
			Message: fmt.Sprintf("[DRY RUN] Configuration is valid and %s-ready", strategy),
			Data: map[string]interface{}{
				"strategy": strategy,
				"dry_run":  true,
				"summary":  summary,
			},
		}
		api.writeJSON(w, response)
		return
	}

	label, note, changeRef := revisionMetadataFromRequest(r)
	if proposalOnly {
		notBefore, err := proposalNotBeforeFromRequest(r)
		if err != nil {
			api.writeManagedError(w, err, http.StatusBadRequest)
			return
		}
		if err := api.enforceProposalSchedule("gateway_config_"+strategy, notBefore); err != nil {
			api.writeManagedError(w, err, http.StatusBadRequest)
			return
		}
		action := "gateway_config_" + strategy
		canaryServices := proposalCanaryServicesFromRequest(r, nil)
		canaryRoutes := proposalCanaryRoutesFromRequest(r, nil)
		canaryHeaders := proposalCanaryHeadersFromRequest(r, nil)
		proposalID, err := api.saveConfigProposalDraft(configProposalDraft{
			Action:            action,
			Strategy:          strategy,
			Proposer:          proposalProposerFromRequest(r),
			Environment:       proposalEnvironmentFromRequest(r),
			CanaryServices:    canaryServices,
			CanaryRoutes:      canaryRoutes,
			CanaryHeaders:     canaryHeaders,
			Label:             label,
			Note:              note,
			ChangeRef:         changeRef,
			NotBefore:         notBefore,
			RequiredApprovals: requiredProposalApprovers(api.gateway.GetConfig(), &configProposalRecord{Action: action}),
			Summary:           summary,
			Config:            simCfg,
		})
		if err != nil {
			api.writeManagedError(w, managedProposalConflict("Failed to create proposal", err), http.StatusInternalServerError)
			return
		}
		api.writeJSON(w, APIResponse{
			Success: true,
			Message: "Configuration proposal created successfully",
			Data: map[string]interface{}{
				"proposal_id":     proposalID,
				"strategy":        strategy,
				"environment":     proposalEnvironmentFromRequest(r),
				"not_before":      notBefore,
				"canary_services": canaryServices,
				"canary_routes":   canaryRoutes,
				"canary_headers":  canaryHeaders,
				"canary_percent":  0,
				"summary":         summary,
			},
		})
		return
	}

	if err := api.applyManagedConfigChange(simCfg, "gateway_config_"+strategy, label, note, changeRef, summary); err != nil {
		api.writeManagedError(w, managedConfigError("Failed to update configuration", err), http.StatusInternalServerError)
		return
	}

	response := APIResponse{
		Success: true,
		Message: fmt.Sprintf("Configuration updated successfully using %s strategy", strategy),
		Data: map[string]interface{}{
			"reload_required": true,
			"summary":         summary,
		},
	}
	api.writeJSON(w, response)
}

func (api *ManagementAPI) reloadGateway(w http.ResponseWriter, r *http.Request) {
	if err := api.gateway.ReloadConfig(); err != nil {
		api.writeManagedError(w, managedConfigError("Failed to reload configuration", err), http.StatusInternalServerError)
		return
	}
	api.lastReload = time.Now()

	response := APIResponse{
		Success: true,
		Message: "Configuration reloaded successfully",
		Data: map[string]interface{}{
			"timestamp": time.Now(),
		},
	}
	api.writeJSON(w, response)
}
