package gateway

import (
	"errors"
	"net/http"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

const (
	agentApprovalSignatureMetricKeyMissing   = "missing"
	agentApprovalSignatureMetricKeyNone      = "none"
	agentApprovalSignatureMetricKeyProvided  = "provided"
	agentApprovalSignatureMetricKeyMismatch  = "mismatch"
	agentApprovalSignatureMetricKeyUntrusted = "untrusted"
	agentApprovalSignatureMetricRouteUnknown = "unknown"
)

func (g *Gateway) enforceAgentApproval(req *http.Request, route config.RouterConfig) error {
	effectiveRoute := graphQLOperationAIRequestRoute(route, req)
	signatureCheckEnabled := req != nil && agentApprovalRequired(effectiveRoute) && agentApprovalSignatureRequired(effectiveRoute)
	keyID := agentApprovalSignatureMetricKeyID(req, effectiveRoute)

	err := enforceAgentApproval(req, route)
	if signatureCheckEnabled {
		g.recordAgentApprovalSignatureCheck(effectiveRoute, keyID, err)
	}
	return err
}

func (g *Gateway) recordAgentApprovalSignatureCheck(route config.RouterConfig, keyID string, err error) {
	if g == nil || g.metrics == nil {
		return
	}
	outcome := "allowed"
	reason := "valid"
	if err != nil {
		outcome = "rejected"
		reason = agentApprovalSignatureMetricReason(err)
	}
	g.metrics.RecordAgentApprovalSignatureCheck(agentApprovalSignatureMetricRoute(route), keyID, outcome, reason)
}

func agentApprovalSignatureMetricRoute(route config.RouterConfig) string {
	if path := strings.TrimSpace(route.Path); path != "" {
		return path
	}
	if name := strings.TrimSpace(route.Name); name != "" {
		return name
	}
	return agentApprovalSignatureMetricRouteUnknown
}

func agentApprovalSignatureMetricKeyID(req *http.Request, route config.RouterConfig) string {
	headerKeyID := ""
	if req != nil {
		headerKeyID = strings.TrimSpace(req.Header.Get(agentApprovalSignatureKeyIDHeader(route)))
	}
	configuredKeyID := strings.TrimSpace(route.AgentApprovalSignatureKeyID)
	candidateKeyID := headerKeyID
	if candidateKeyID == "" {
		candidateKeyID = configuredKeyID
	}

	if len(route.AgentApprovalSignatureKeys) > 0 {
		if candidateKeyID == "" {
			return agentApprovalSignatureMetricKeyMissing
		}
		if canonicalKeyID, ok := canonicalAgentApprovalSignatureKeyID(route, candidateKeyID); ok {
			return canonicalKeyID
		}
		return agentApprovalSignatureMetricKeyUntrusted
	}
	if configuredKeyID != "" {
		if headerKeyID != "" && !strings.EqualFold(headerKeyID, configuredKeyID) {
			return agentApprovalSignatureMetricKeyMismatch
		}
		return configuredKeyID
	}
	if headerKeyID != "" {
		return agentApprovalSignatureMetricKeyProvided
	}
	return agentApprovalSignatureMetricKeyNone
}

func canonicalAgentApprovalSignatureKeyID(route config.RouterConfig, keyID string) (string, bool) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return "", false
	}
	for configuredKeyID := range route.AgentApprovalSignatureKeys {
		canonicalKeyID := strings.TrimSpace(configuredKeyID)
		if strings.EqualFold(canonicalKeyID, keyID) {
			return canonicalKeyID, true
		}
	}
	return "", false
}

func agentApprovalSignatureMetricReason(err error) string {
	if err == nil {
		return "valid"
	}
	message := strings.ToLower(err.Error())

	var gatewayErr *coreerrors.GatewayError
	field := ""
	if errors.As(err, &gatewayErr) && gatewayErr != nil {
		if rawField, ok := gatewayErr.Details["field"].(string); ok {
			field = strings.ToLower(strings.TrimSpace(rawField))
		}
	}

	switch {
	case strings.Contains(message, "missing required agent approval signature key id header"):
		return "missing_key_id"
	case strings.Contains(message, "signature key id is not trusted"):
		return "untrusted_key_id"
	case strings.Contains(message, "signature key id must match"):
		return "key_id_mismatch"
	case strings.Contains(message, "signature key is disabled"):
		return "disabled_key"
	case strings.Contains(message, "signature key is not active yet"):
		return "inactive_key"
	case strings.Contains(message, "signature key has expired"):
		return "expired_key"
	case strings.Contains(field, "agentapprovalsignaturesecret") || strings.Contains(message, "signature secret"):
		return "missing_secret"
	case strings.Contains(message, "missing required agent approval signature timestamp header"):
		return "missing_timestamp"
	case strings.Contains(message, "signature timestamp header must use"):
		return "invalid_timestamp"
	case strings.Contains(message, "signature timestamp must not be in the future"):
		return "future_timestamp"
	case strings.Contains(message, "signature has expired"):
		return "expired_signature"
	case strings.Contains(message, "missing required agent approval signature header"):
		return "missing_signature"
	case strings.Contains(message, "signature must be a sha-256"):
		return "malformed_signature"
	case strings.Contains(message, "signature is invalid"):
		return "invalid_signature"
	case strings.Contains(message, "agent approval request body hash"):
		return "body_hash_binding_failed"
	case strings.Contains(message, "agent approval has expired") || strings.Contains(message, "approval issued-at"):
		return "approval_freshness_failed"
	case strings.Contains(message, "agent approval context"):
		return "context_binding_failed"
	case strings.Contains(message, "agent approval action id"):
		return "action_id_binding_failed"
	case strings.Contains(message, "agent approval risk"):
		return "risk_binding_failed"
	case strings.Contains(message, "missing required agent approval header"):
		return "missing_approval"
	default:
		return "approval_policy_rejected"
	}
}
