package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

var defaultAgentContextHeaders = []string{"X-Agent-Id", "X-Agent-Session", "X-Agent-Purpose"}
var defaultAgentApprovalHeaders = []string{"X-Agent-Approval-Id", "X-Agent-Approved-By"}
var defaultAgentApprovalIDHeaders = []string{"X-Agent-Approval-Id"}
var defaultAgentApprovalContextHeaders = map[string]string{
	"X-Agent-Id":      "X-Agent-Approved-Agent-Id",
	"X-Agent-Session": "X-Agent-Approved-Session",
	"X-Agent-Purpose": "X-Agent-Approved-Purpose",
}
var defaultAgentApprovalRiskHeaders = []string{"X-Agent-Approved-Risk"}
var defaultAgentApprovalActionIDHeaders = []string{"X-Agent-Approved-Action-Id"}
var defaultAgentApprovalRequestBodyHashHeaders = []string{"X-Agent-Approved-Request-Body-SHA256"}
var defaultAgentApprovalIssuedAtHeaders = []string{"X-Agent-Approval-Issued-At"}
var defaultAgentActionIDHeaders = []string{agentActionIDHeader}

const defaultAgentApprovalSignatureHeader = "X-Agent-Approval-Signature"
const defaultAgentApprovalSignatureTimestampHeader = "X-Agent-Approval-Signature-Timestamp"
const defaultAgentApprovalSignatureKeyIDHeader = "X-Agent-Approval-Key-Id"
const defaultAgentActionReplayWindow = 10 * time.Minute
const defaultAgentApprovalReplayWindow = 10 * time.Minute
const defaultAgentReplayMaxEntries = 100000
const defaultAgentApprovalSignatureMaxAge = 5 * time.Minute
const agentApprovalFutureSkew = 30 * time.Second
const agentReplayUnconfiguredOperation = "unconfigured_operation"

func enforceAgentContext(req *http.Request, route config.RouterConfig) error {
	route = graphQLOperationAIRequestRoute(route, req)
	if req == nil || !route.RequireAgentContext {
		return nil
	}
	for _, headerName := range agentContextHeaders(route) {
		if strings.TrimSpace(req.Header.Get(headerName)) == "" {
			return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent context header %q", headerName))
		}
	}
	return nil
}

func agentContextHeaders(route config.RouterConfig) []string {
	if len(route.AgentContextHeaders) == 0 {
		return append([]string(nil), defaultAgentContextHeaders...)
	}
	headers := make([]string, 0, len(route.AgentContextHeaders))
	for _, header := range route.AgentContextHeaders {
		header = strings.TrimSpace(header)
		if header != "" {
			headers = append(headers, header)
		}
	}
	if len(headers) == 0 {
		return append([]string(nil), defaultAgentContextHeaders...)
	}
	return headers
}

func enforceAgentApproval(req *http.Request, route config.RouterConfig) error {
	route = graphQLOperationAIRequestRoute(route, req)
	if req == nil || !agentApprovalRequired(route) {
		return nil
	}
	for _, headerName := range agentApprovalHeaders(route) {
		if strings.TrimSpace(req.Header.Get(headerName)) == "" {
			return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval header %q", headerName))
		}
	}
	if err := enforceAgentApprovalContextBinding(req, route); err != nil {
		return err
	}
	if route.BindAgentApprovalToActionID {
		actionID, err := requireAgentActionID(req, route)
		if err != nil {
			return err
		}
		for _, headerName := range agentApprovalActionIDHeaders(route) {
			approvedActionID := strings.TrimSpace(req.Header.Get(headerName))
			if approvedActionID == "" {
				return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval action id header %q", headerName))
			}
			if approvedActionID != actionID {
				return coreerrors.NewValidationError(headerName, "agent approval action id must match agent action id")
			}
		}
	}
	if err := enforceAgentApprovalRiskBinding(req, route); err != nil {
		return err
	}
	if err := enforceAgentApprovalRequestBodyHashBinding(req, route); err != nil {
		return err
	}
	if err := enforceAgentApprovalFreshness(req, route); err != nil {
		return err
	}
	if err := enforceAgentApprovalSignature(req, route); err != nil {
		return err
	}
	return nil
}

func agentApprovalRequired(route config.RouterConfig) bool {
	if route.RequireAgentApproval {
		return true
	}
	risk := strings.ToLower(strings.TrimSpace(route.AgentActionRisk))
	if risk == "" {
		return false
	}
	for _, requiredRisk := range route.AgentApprovalRequiredRisks {
		if strings.EqualFold(strings.TrimSpace(requiredRisk), risk) {
			return true
		}
	}
	return false
}

func agentApprovalHeaders(route config.RouterConfig) []string {
	if len(route.AgentApprovalHeaders) == 0 {
		return append([]string(nil), defaultAgentApprovalHeaders...)
	}
	headers := make([]string, 0, len(route.AgentApprovalHeaders))
	for _, header := range route.AgentApprovalHeaders {
		header = strings.TrimSpace(header)
		if header != "" {
			headers = append(headers, header)
		}
	}
	if len(headers) == 0 {
		return append([]string(nil), defaultAgentApprovalHeaders...)
	}
	return headers
}

func requireAgentApprovalID(req *http.Request, route config.RouterConfig) (string, error) {
	if req == nil {
		return "", nil
	}
	approvalID := ""
	for _, headerName := range agentApprovalIDHeaders(route) {
		value := strings.TrimSpace(req.Header.Get(headerName))
		if value == "" {
			return "", coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval id header %q", headerName))
		}
		if approvalID == "" {
			approvalID = value
		}
	}
	return approvalID, nil
}

func agentApprovalIDHeaders(route config.RouterConfig) []string {
	if len(route.AgentApprovalIDHeaders) == 0 {
		return append([]string(nil), defaultAgentApprovalIDHeaders...)
	}
	headers := make([]string, 0, len(route.AgentApprovalIDHeaders))
	for _, header := range route.AgentApprovalIDHeaders {
		header = strings.TrimSpace(header)
		if header != "" {
			headers = append(headers, header)
		}
	}
	if len(headers) == 0 {
		return append([]string(nil), defaultAgentApprovalIDHeaders...)
	}
	return headers
}

func agentApprovalActionIDHeaders(route config.RouterConfig) []string {
	if len(route.AgentApprovalActionIDHeaders) == 0 {
		return append([]string(nil), defaultAgentApprovalActionIDHeaders...)
	}
	headers := make([]string, 0, len(route.AgentApprovalActionIDHeaders))
	for _, header := range route.AgentApprovalActionIDHeaders {
		header = strings.TrimSpace(header)
		if header != "" {
			headers = append(headers, header)
		}
	}
	if len(headers) == 0 {
		return append([]string(nil), defaultAgentApprovalActionIDHeaders...)
	}
	return headers
}

func enforceAgentApprovalContextBinding(req *http.Request, route config.RouterConfig) error {
	if !route.BindAgentApprovalToContext {
		return nil
	}
	bindings := agentApprovalContextBindings(route)
	for _, contextHeader := range sortedStringMapKeys(bindings) {
		approvalHeader := bindings[contextHeader]
		contextValue := strings.TrimSpace(req.Header.Get(contextHeader))
		if contextValue == "" {
			return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent context header %q for approval binding", contextHeader))
		}
		approvedContextValue := strings.TrimSpace(req.Header.Get(approvalHeader))
		if approvedContextValue == "" {
			return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval context header %q", approvalHeader))
		}
		if approvedContextValue != contextValue {
			return coreerrors.NewValidationError(approvalHeader, fmt.Sprintf("agent approval context header must match %s", contextHeader))
		}
	}
	return nil
}

func agentApprovalContextBindings(route config.RouterConfig) map[string]string {
	if len(route.AgentApprovalContextHeaders) == 0 {
		return cloneStringMap(defaultAgentApprovalContextHeaders)
	}
	bindings := make(map[string]string, len(route.AgentApprovalContextHeaders))
	for contextHeader, approvalHeader := range route.AgentApprovalContextHeaders {
		contextHeader = strings.TrimSpace(contextHeader)
		approvalHeader = strings.TrimSpace(approvalHeader)
		if contextHeader != "" && approvalHeader != "" {
			bindings[contextHeader] = approvalHeader
		}
	}
	if len(bindings) == 0 {
		return cloneStringMap(defaultAgentApprovalContextHeaders)
	}
	return bindings
}

func cloneStringMap(values map[string]string) map[string]string {
	cloned := make(map[string]string, len(values))
	for key, value := range values {
		cloned[key] = value
	}
	return cloned
}

func sortedStringMapKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func enforceAgentApprovalRiskBinding(req *http.Request, route config.RouterConfig) error {
	if !route.BindAgentApprovalToRisk {
		return nil
	}
	risk := strings.ToLower(strings.TrimSpace(route.AgentActionRisk))
	if risk == "" {
		return coreerrors.NewValidationError("agentActionRisk", "agent action risk is required when binding agent approval to risk")
	}
	for _, headerName := range agentApprovalRiskHeaders(route) {
		approvedRisk := strings.ToLower(strings.TrimSpace(req.Header.Get(headerName)))
		if approvedRisk == "" {
			return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval risk header %q", headerName))
		}
		if !knownAgentActionRisk(approvedRisk) {
			return coreerrors.NewValidationError(headerName, "agent approval risk must be read_only, writes_data, external_message, deletes_data, sends_money, or privileged")
		}
		if approvedRisk != risk {
			return coreerrors.NewValidationError(headerName, "agent approval risk must match agent action risk")
		}
	}
	return nil
}

func knownAgentActionRisk(risk string) bool {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case "read_only", "writes_data", "external_message", "deletes_data", "sends_money", "privileged":
		return true
	default:
		return false
	}
}

func agentApprovalRiskHeaders(route config.RouterConfig) []string {
	if len(route.AgentApprovalRiskHeaders) == 0 {
		return append([]string(nil), defaultAgentApprovalRiskHeaders...)
	}
	headers := make([]string, 0, len(route.AgentApprovalRiskHeaders))
	for _, header := range route.AgentApprovalRiskHeaders {
		header = strings.TrimSpace(header)
		if header != "" {
			headers = append(headers, header)
		}
	}
	if len(headers) == 0 {
		return append([]string(nil), defaultAgentApprovalRiskHeaders...)
	}
	return headers
}

func enforceAgentApprovalRequestBodyHashBinding(req *http.Request, route config.RouterConfig) error {
	if !route.BindAgentApprovalToRequestBodyHash {
		return nil
	}
	bodyBytes, err := cloneRequestBody(req)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(bodyBytes)
	expectedHash := hex.EncodeToString(sum[:])
	for _, headerName := range agentApprovalRequestBodyHashHeaders(route) {
		raw := strings.TrimSpace(req.Header.Get(headerName))
		if raw == "" {
			return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval request body hash header %q", headerName))
		}
		approvedHash, ok := normalizeAgentApprovalRequestBodyHash(raw)
		if !ok {
			return coreerrors.NewValidationError(headerName, "agent approval request body hash must be a SHA-256 hex digest")
		}
		if approvedHash != expectedHash {
			return coreerrors.NewValidationError(headerName, "agent approval request body hash must match request body SHA-256")
		}
	}
	return nil
}

func normalizeAgentApprovalRequestBodyHash(value string) (string, bool) {
	normalized := strings.TrimSpace(value)
	if normalized == "" {
		return "", false
	}
	const prefix = "sha256:"
	if len(normalized) >= len(prefix) && strings.EqualFold(normalized[:len(prefix)], prefix) {
		normalized = strings.TrimSpace(normalized[len(prefix):])
	}
	normalized = strings.ToLower(strings.TrimSpace(normalized))
	decoded, err := hex.DecodeString(normalized)
	if err != nil || len(decoded) != sha256.Size {
		return "", false
	}
	return normalized, true
}

func agentApprovalRequestBodyHashHeaders(route config.RouterConfig) []string {
	if len(route.AgentApprovalRequestBodyHashHeaders) == 0 {
		return append([]string(nil), defaultAgentApprovalRequestBodyHashHeaders...)
	}
	headers := make([]string, 0, len(route.AgentApprovalRequestBodyHashHeaders))
	for _, header := range route.AgentApprovalRequestBodyHashHeaders {
		header = strings.TrimSpace(header)
		if header != "" {
			headers = append(headers, header)
		}
	}
	if len(headers) == 0 {
		return append([]string(nil), defaultAgentApprovalRequestBodyHashHeaders...)
	}
	return headers
}

func enforceAgentApprovalFreshness(req *http.Request, route config.RouterConfig) error {
	maxAge, enabled, err := agentApprovalMaxAge(route)
	if err != nil || !enabled {
		return err
	}
	now := time.Now().UTC()
	for _, headerName := range agentApprovalIssuedAtHeaders(route) {
		raw := strings.TrimSpace(req.Header.Get(headerName))
		if raw == "" {
			return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval issued-at header %q", headerName))
		}
		issuedAt, err := parseAgentApprovalIssuedAt(raw)
		if err != nil {
			return coreerrors.NewValidationError(headerName, "agent approval issued-at header must use RFC3339 timestamp format")
		}
		if issuedAt.After(now.Add(agentApprovalFutureSkew)) {
			return coreerrors.NewValidationError(headerName, "agent approval issued-at header must not be in the future")
		}
		if now.Sub(issuedAt) > maxAge {
			return coreerrors.NewValidationError(headerName, "agent approval has expired")
		}
	}
	return nil
}

func agentApprovalMaxAge(route config.RouterConfig) (time.Duration, bool, error) {
	value := strings.TrimSpace(route.AgentApprovalMaxAge)
	if value == "" {
		return 0, false, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, false, coreerrors.NewValidationError("agentApprovalMaxAge", "agentApprovalMaxAge must use a positive duration format")
	}
	return parsed, true, nil
}

func parseAgentApprovalIssuedAt(value string) (time.Time, error) {
	issuedAt, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}, err
	}
	return issuedAt.UTC(), nil
}

func agentApprovalIssuedAtHeaders(route config.RouterConfig) []string {
	if len(route.AgentApprovalIssuedAtHeaders) == 0 {
		return append([]string(nil), defaultAgentApprovalIssuedAtHeaders...)
	}
	headers := make([]string, 0, len(route.AgentApprovalIssuedAtHeaders))
	for _, header := range route.AgentApprovalIssuedAtHeaders {
		header = strings.TrimSpace(header)
		if header != "" {
			headers = append(headers, header)
		}
	}
	if len(headers) == 0 {
		return append([]string(nil), defaultAgentApprovalIssuedAtHeaders...)
	}
	return headers
}

func enforceAgentApprovalSignature(req *http.Request, route config.RouterConfig) error {
	if !agentApprovalSignatureRequired(route) {
		return nil
	}
	keyID, err := agentApprovalSignatureKeyID(req, route)
	if err != nil {
		return err
	}
	secrets, err := agentApprovalSignatureSecrets(route, keyID)
	if err != nil {
		return err
	}
	if len(secrets) == 0 {
		return coreerrors.NewValidationError("agentApprovalSignatureSecret", "agent approval signature secret or env-backed secret is required when approval signature is enabled")
	}
	timestampHeader := agentApprovalSignatureTimestampHeader(route)
	timestampValue := strings.TrimSpace(req.Header.Get(timestampHeader))
	if timestampValue == "" {
		return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval signature timestamp header %q", timestampHeader))
	}
	timestamp, err := parseAgentApprovalIssuedAt(timestampValue)
	if err != nil {
		return coreerrors.NewValidationError(timestampHeader, "agent approval signature timestamp header must use RFC3339 timestamp format")
	}
	now := time.Now().UTC()
	maxAge, err := agentApprovalSignatureMaxAge(route)
	if err != nil {
		return err
	}
	if timestamp.After(now.Add(agentApprovalFutureSkew)) {
		return coreerrors.NewValidationError(timestampHeader, "agent approval signature timestamp must not be in the future")
	}
	if now.Sub(timestamp) > maxAge {
		return coreerrors.NewValidationError(timestampHeader, "agent approval signature has expired")
	}

	signatureHeader := agentApprovalSignatureHeader(route)
	rawSignature := strings.TrimSpace(req.Header.Get(signatureHeader))
	if rawSignature == "" {
		return coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval signature header %q", signatureHeader))
	}
	actualSignature, ok := normalizeAgentApprovalSignature(rawSignature)
	if !ok {
		return coreerrors.NewValidationError(signatureHeader, "agent approval signature must be a SHA-256 HMAC hex digest")
	}
	payload, err := agentApprovalSignaturePayload(req, route, timestampValue, keyID)
	if err != nil {
		return err
	}
	for _, secret := range secrets {
		expectedSignature, ok := normalizeAgentApprovalSignature(signAgentApprovalPayload(secret, payload))
		if ok && hmac.Equal(actualSignature, expectedSignature) {
			return nil
		}
	}
	return coreerrors.NewValidationError(signatureHeader, "agent approval signature is invalid")
}

func agentApprovalSignatureRequired(route config.RouterConfig) bool {
	return route.RequireAgentApprovalSignature ||
		strings.TrimSpace(route.AgentApprovalSignatureSecret) != "" ||
		strings.TrimSpace(route.AgentApprovalSignatureSecretEnv) != "" ||
		len(route.AgentApprovalSignatureKeys) > 0 ||
		len(route.AgentApprovalSignaturePreviousSecrets) > 0 ||
		len(route.AgentApprovalSignaturePreviousSecretEnvs) > 0
}

func agentApprovalSignatureHeader(route config.RouterConfig) string {
	header := strings.TrimSpace(route.AgentApprovalSignatureHeader)
	if header == "" {
		return defaultAgentApprovalSignatureHeader
	}
	return header
}

func agentApprovalSignatureTimestampHeader(route config.RouterConfig) string {
	header := strings.TrimSpace(route.AgentApprovalSignatureTimestampHeader)
	if header == "" {
		return defaultAgentApprovalSignatureTimestampHeader
	}
	return header
}

func agentApprovalSignatureKeyIDHeader(route config.RouterConfig) string {
	header := strings.TrimSpace(route.AgentApprovalSignatureKeyIDHeader)
	if header == "" {
		return defaultAgentApprovalSignatureKeyIDHeader
	}
	return header
}

func agentApprovalSignatureMaxAge(route config.RouterConfig) (time.Duration, error) {
	value := strings.TrimSpace(route.AgentApprovalSignatureMaxAge)
	if value == "" {
		return defaultAgentApprovalSignatureMaxAge, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return 0, coreerrors.NewValidationError("agentApprovalSignatureMaxAge", "agentApprovalSignatureMaxAge must use a positive duration format")
	}
	return parsed, nil
}

func normalizeAgentApprovalSignature(value string) ([]byte, bool) {
	normalized := strings.TrimSpace(value)
	if normalized == "" {
		return nil, false
	}
	lower := strings.ToLower(normalized)
	switch {
	case strings.HasPrefix(lower, "sha256="):
		normalized = strings.TrimSpace(normalized[len("sha256="):])
	case strings.HasPrefix(lower, "sha256:"):
		normalized = strings.TrimSpace(normalized[len("sha256:"):])
	}
	decoded, err := hex.DecodeString(normalized)
	if err != nil || len(decoded) != sha256.Size {
		return nil, false
	}
	return decoded, true
}

func signAgentApprovalPayload(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func agentApprovalSignatureKeyID(req *http.Request, route config.RouterConfig) (string, error) {
	keyIDHeader := agentApprovalSignatureKeyIDHeader(route)
	headerKeyID := ""
	if req != nil {
		headerKeyID = strings.TrimSpace(req.Header.Get(keyIDHeader))
	}
	configuredKeyID := strings.TrimSpace(route.AgentApprovalSignatureKeyID)
	if headerKeyID != "" {
		if configuredKeyID != "" && len(route.AgentApprovalSignatureKeys) == 0 && !strings.EqualFold(headerKeyID, configuredKeyID) {
			return "", coreerrors.NewValidationError(keyIDHeader, "agent approval signature key id must match configured key id")
		}
		return headerKeyID, nil
	}
	if configuredKeyID != "" {
		return configuredKeyID, nil
	}
	if len(route.AgentApprovalSignatureKeys) > 0 {
		return "", coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent approval signature key id header %q", keyIDHeader))
	}
	return "", nil
}

func agentApprovalSignatureSecrets(route config.RouterConfig, keyID string) ([]string, error) {
	if strings.TrimSpace(keyID) != "" || len(route.AgentApprovalSignatureKeys) > 0 {
		if len(route.AgentApprovalSignatureKeys) > 0 {
			key, ok := agentApprovalSignatureKey(route, keyID)
			if !ok {
				return nil, coreerrors.NewValidationError(agentApprovalSignatureKeyIDHeader(route), "agent approval signature key id is not trusted")
			}
			if err := enforceAgentApprovalSignatureKeyLifecycle(key, agentApprovalSignatureKeyIDHeader(route)); err != nil {
				return nil, err
			}
			secrets := agentApprovalSignatureKeySecrets(key)
			if len(secrets) == 0 {
				return nil, coreerrors.NewValidationError("agentApprovalSignatureKeys", "agent approval signature key must define secret or secretEnv")
			}
			return secrets, nil
		}
	}
	secrets := make([]string, 0, 2+len(route.AgentApprovalSignaturePreviousSecrets)+len(route.AgentApprovalSignaturePreviousSecretEnvs))
	seen := make(map[string]struct{})
	add := func(secret string) {
		secret = strings.TrimSpace(secret)
		if secret == "" {
			return
		}
		if _, exists := seen[secret]; exists {
			return
		}
		seen[secret] = struct{}{}
		secrets = append(secrets, secret)
	}
	add(route.AgentApprovalSignatureSecret)
	if envName := strings.TrimSpace(route.AgentApprovalSignatureSecretEnv); envName != "" {
		add(os.Getenv(envName))
	}
	for _, secret := range route.AgentApprovalSignaturePreviousSecrets {
		add(secret)
	}
	for _, envName := range route.AgentApprovalSignaturePreviousSecretEnvs {
		if envName = strings.TrimSpace(envName); envName != "" {
			add(os.Getenv(envName))
		}
	}
	return secrets, nil
}

func agentApprovalSignatureKey(route config.RouterConfig, keyID string) (config.AgentApprovalSignatureKeyConfig, bool) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return config.AgentApprovalSignatureKeyConfig{}, false
	}
	for configuredKeyID, key := range route.AgentApprovalSignatureKeys {
		if strings.EqualFold(strings.TrimSpace(configuredKeyID), keyID) {
			return key, true
		}
	}
	return config.AgentApprovalSignatureKeyConfig{}, false
}

func enforceAgentApprovalSignatureKeyLifecycle(key config.AgentApprovalSignatureKeyConfig, field string) error {
	if key.Disabled {
		return coreerrors.NewValidationError(field, "agent approval signature key is disabled")
	}
	now := time.Now().UTC()
	if notBefore := strings.TrimSpace(key.NotBefore); notBefore != "" {
		parsed, err := time.Parse(time.RFC3339Nano, notBefore)
		if err != nil {
			return coreerrors.NewValidationError("agentApprovalSignatureKeys", "agent approval signature key notBefore must use RFC3339 timestamp format")
		}
		if now.Before(parsed.UTC()) {
			return coreerrors.NewValidationError(field, "agent approval signature key is not active yet")
		}
	}
	if notAfter := strings.TrimSpace(key.NotAfter); notAfter != "" {
		parsed, err := time.Parse(time.RFC3339Nano, notAfter)
		if err != nil {
			return coreerrors.NewValidationError("agentApprovalSignatureKeys", "agent approval signature key notAfter must use RFC3339 timestamp format")
		}
		if !now.Before(parsed.UTC()) {
			return coreerrors.NewValidationError(field, "agent approval signature key has expired")
		}
	}
	return nil
}

func agentApprovalSignatureKeySecrets(key config.AgentApprovalSignatureKeyConfig) []string {
	secrets := make([]string, 0, 2)
	seen := make(map[string]struct{})
	add := func(secret string) {
		secret = strings.TrimSpace(secret)
		if secret == "" {
			return
		}
		if _, exists := seen[secret]; exists {
			return
		}
		seen[secret] = struct{}{}
		secrets = append(secrets, secret)
	}
	add(key.Secret)
	if envName := strings.TrimSpace(key.SecretEnv); envName != "" {
		add(os.Getenv(envName))
	}
	return secrets
}

func agentApprovalSignaturePayload(req *http.Request, route config.RouterConfig, timestamp string, keyID string) ([]byte, error) {
	bodyBytes, err := cloneRequestBody(req)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(bodyBytes)
	lines := []string{
		"iket-agent-approval-v1",
		"timestamp:" + strings.TrimSpace(timestamp),
		"method:" + strings.ToUpper(strings.TrimSpace(req.Method)),
		"target:" + agentApprovalSignatureRequestTarget(req),
		"route_path:" + strings.TrimSpace(route.Path),
		"agent_action_risk:" + strings.ToLower(strings.TrimSpace(route.AgentActionRisk)),
		"key_id:" + strings.TrimSpace(keyID),
		"request_body_sha256:" + hex.EncodeToString(sum[:]),
	}
	for _, headerName := range agentApprovalSignatureCoveredHeaders(route) {
		lines = append(lines, "header:"+http.CanonicalHeaderKey(headerName)+":"+strings.TrimSpace(req.Header.Get(headerName)))
	}
	return []byte(strings.Join(lines, "\n")), nil
}

func agentApprovalSignatureRequestTarget(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	return strings.TrimSpace(req.URL.RequestURI())
}

func agentApprovalSignatureCoveredHeaders(route config.RouterConfig) []string {
	seen := make(map[string]string)
	add := func(headers ...string) {
		for _, header := range headers {
			header = strings.TrimSpace(header)
			if header == "" {
				continue
			}
			key := strings.ToLower(header)
			if _, exists := seen[key]; !exists {
				seen[key] = header
			}
		}
	}
	add(agentApprovalHeaders(route)...)
	if route.RequireAgentContext || route.BindAgentApprovalToContext {
		add(agentContextHeaders(route)...)
	}
	if route.BindAgentApprovalToContext {
		bindings := agentApprovalContextBindings(route)
		for _, contextHeader := range sortedStringMapKeys(bindings) {
			add(contextHeader, bindings[contextHeader])
		}
	}
	if route.RequireAgentActionID || route.BindAgentApprovalToActionID || route.RejectDuplicateAgentActionID || strings.TrimSpace(route.AgentActionIDReplayWindow) != "" {
		add(agentActionIDHeaders(route)...)
	}
	if route.BindAgentApprovalToActionID {
		add(agentApprovalActionIDHeaders(route)...)
	}
	if route.BindAgentApprovalToRisk {
		add(agentApprovalRiskHeaders(route)...)
	}
	if route.BindAgentApprovalToRequestBodyHash {
		add(agentApprovalRequestBodyHashHeaders(route)...)
	}
	if strings.TrimSpace(route.AgentApprovalMaxAge) != "" {
		add(agentApprovalIssuedAtHeaders(route)...)
	}
	if agentApprovalReplayEnabled(route) && agentApprovalRequired(route) {
		add(agentApprovalIDHeaders(route)...)
	}

	headers := make([]string, 0, len(seen))
	for _, header := range seen {
		headers = append(headers, header)
	}
	sort.Slice(headers, func(i, j int) bool {
		return strings.ToLower(headers[i]) < strings.ToLower(headers[j])
	})
	return headers
}

func enforceAgentActionID(req *http.Request, route config.RouterConfig) error {
	route = graphQLOperationAIRequestRoute(route, req)
	if req == nil || !route.RequireAgentActionID {
		return nil
	}
	_, err := requireAgentActionID(req, route)
	return err
}

func requireAgentActionID(req *http.Request, route config.RouterConfig) (string, error) {
	if req == nil {
		return "", nil
	}
	actionID := ""
	for _, headerName := range agentActionIDHeaders(route) {
		value := strings.TrimSpace(req.Header.Get(headerName))
		if value == "" {
			return "", coreerrors.NewRequiredFieldError(fmt.Sprintf("missing required agent action id header %q", headerName))
		}
		if actionID == "" {
			actionID = value
		}
	}
	if actionID != "" {
		req.Header.Set(agentActionIDHeader, actionID)
		*req = *req.WithContext(context.WithValue(req.Context(), agentActionIDKey, actionID))
	}
	return actionID, nil
}

func agentActionIDHeaders(route config.RouterConfig) []string {
	if len(route.AgentActionIDHeaders) == 0 {
		return append([]string(nil), defaultAgentActionIDHeaders...)
	}
	headers := make([]string, 0, len(route.AgentActionIDHeaders))
	for _, header := range route.AgentActionIDHeaders {
		header = strings.TrimSpace(header)
		if header != "" {
			headers = append(headers, header)
		}
	}
	if len(headers) == 0 {
		return append([]string(nil), defaultAgentActionIDHeaders...)
	}
	return headers
}

func (g *Gateway) enforceAgentActionReplay(req *http.Request, route config.RouterConfig) error {
	if g == nil || req == nil {
		return nil
	}
	route = graphQLOperationAIRequestRoute(route, req)
	if !agentActionReplayEnabled(route) {
		return nil
	}
	metricRoute := agentReplayMetricRoute(route, req)
	actionID, err := requireAgentActionID(req, route)
	if err != nil {
		g.recordAgentReplayCheck(metricRoute, "agent_action_id", "rejected", "missing_id")
		return err
	}
	window := agentActionReplayWindow(route)
	now := time.Now().UTC()
	key := agentActionReplayKey(req, route, actionID)
	ledgerKeyPrefix := agentReplayLedgerKeyPrefix(req, route)
	maxEntries := agentActionReplayMaxEntries(route)

	g.agentActionStateMu.Lock()
	if g.agentActionState == nil {
		g.agentActionState = make(map[string]time.Time)
	}
	pruneExpiredAgentReplayState(g.agentActionState, now)
	if expiresAt, exists := g.agentActionState[key]; exists && expiresAt.After(now) {
		entries := countAgentReplayStateEntries(g.agentActionState, ledgerKeyPrefix)
		g.agentActionStateMu.Unlock()
		g.recordAgentReplayCheck(metricRoute, "agent_action_id", "rejected", "duplicate")
		g.recordAgentReplayLedgerState(metricRoute, "agent_action_id", entries, maxEntries)
		return coreerrors.NewCodeError(coreerrors.CodeConflict, "agent action id was already accepted within replay window", nil)
	}
	evicted := limitAgentReplayStateEntries(g.agentActionState, ledgerKeyPrefix, maxEntries)
	g.agentActionState[key] = now.Add(window)
	entries := countAgentReplayStateEntries(g.agentActionState, ledgerKeyPrefix)
	g.agentActionStateMu.Unlock()
	g.recordAgentReplayCheck(metricRoute, "agent_action_id", "accepted", "valid")
	g.recordAgentReplayEvictions(metricRoute, "agent_action_id", evicted)
	g.recordAgentReplayLedgerState(metricRoute, "agent_action_id", entries, maxEntries)
	return nil
}

func agentActionReplayEnabled(route config.RouterConfig) bool {
	return route.RejectDuplicateAgentActionID || strings.TrimSpace(route.AgentActionIDReplayWindow) != ""
}

func agentActionReplayWindow(route config.RouterConfig) time.Duration {
	value := strings.TrimSpace(route.AgentActionIDReplayWindow)
	if value == "" {
		return defaultAgentActionReplayWindow
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return defaultAgentActionReplayWindow
	}
	return parsed
}

func agentActionReplayMaxEntries(route config.RouterConfig) int {
	if route.AgentActionIDReplayMaxEntries > 0 {
		return route.AgentActionIDReplayMaxEntries
	}
	return defaultAgentReplayMaxEntries
}

func agentActionReplayKey(req *http.Request, route config.RouterConfig, actionID string) string {
	return agentReplayRouteKeyPrefix(req, route) + strings.TrimSpace(actionID)
}

func agentReplayRouteKeyPrefix(req *http.Request, route config.RouterConfig) string {
	return agentReplayLedgerKeyPrefix(req, route) + agentReplayOperationScope(req, route) + "|"
}

func agentReplayLedgerKeyPrefix(req *http.Request, route config.RouterConfig) string {
	method := ""
	if req != nil {
		method = strings.ToUpper(strings.TrimSpace(req.Method))
	}
	return strings.TrimSpace(route.ServiceName) + "|" + strings.TrimSpace(route.Path) + "|" + method + "|" + agentReplayOperationLedgerScope(req, route) + "|"
}

func agentReplayOperationLedgerScope(req *http.Request, route config.RouterConfig) string {
	return strings.ToLower(agentReplayOperationMetricScope(req, route))
}

func agentReplayOperationScope(req *http.Request, route config.RouterConfig) string {
	return strings.ToLower(agentReplayOperationName(req, route))
}

func agentReplayOperationName(req *http.Request, route config.RouterConfig) string {
	if req == nil || !strings.EqualFold(strings.TrimSpace(route.Protocol), "graphql") {
		return ""
	}
	operationName := graphQLOperationNameFromRequest(req)
	if strings.TrimSpace(operationName) == "" {
		queryText, _, extractedOperationName, _, err := extractGraphQLRouteMetadata(req, route)
		if err == nil {
			operationName = extractedOperationName
			if strings.TrimSpace(operationName) == "" {
				operationName = inferGraphQLOperationName(queryText)
			}
		}
	}
	return strings.TrimSpace(operationName)
}

func agentReplayOperationMetricScope(req *http.Request, route config.RouterConfig) string {
	operationName := agentReplayOperationName(req, route)
	if operationName == "" {
		return ""
	}
	for configuredName := range route.GraphQLOperationPolicies {
		canonicalName := strings.TrimSpace(configuredName)
		if strings.EqualFold(canonicalName, operationName) {
			return canonicalName
		}
	}
	return agentReplayUnconfiguredOperation
}

func agentReplayMetricRoute(route config.RouterConfig, req *http.Request) string {
	routeLabel := agentApprovalSignatureMetricRoute(route)
	operationName := agentReplayOperationMetricScope(req, route)
	if operationName == "" {
		return routeLabel
	}
	return routeLabel + "#" + operationName
}

func agentActionReplayPolicyStatusReason(err error) (int, string) {
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "missing required agent action id") {
		return http.StatusBadRequest, "agent_action_id"
	}
	return http.StatusConflict, "agent_action_replay"
}

func (g *Gateway) enforceAgentApprovalReplay(req *http.Request, route config.RouterConfig) error {
	if g == nil || req == nil {
		return nil
	}
	route = graphQLOperationAIRequestRoute(route, req)
	if !agentApprovalReplayEnabled(route) || !agentApprovalRequired(route) {
		return nil
	}
	metricRoute := agentReplayMetricRoute(route, req)
	approvalID, err := requireAgentApprovalID(req, route)
	if err != nil {
		g.recordAgentReplayCheck(metricRoute, "agent_approval_id", "rejected", "missing_id")
		return err
	}
	window := agentApprovalReplayWindow(route)
	now := time.Now().UTC()
	key := agentApprovalReplayKey(req, route, approvalID)
	ledgerKeyPrefix := agentReplayLedgerKeyPrefix(req, route)
	maxEntries := agentApprovalReplayMaxEntries(route)

	g.agentApprovalStateMu.Lock()
	if g.agentApprovalState == nil {
		g.agentApprovalState = make(map[string]time.Time)
	}
	pruneExpiredAgentReplayState(g.agentApprovalState, now)
	if expiresAt, exists := g.agentApprovalState[key]; exists && expiresAt.After(now) {
		entries := countAgentReplayStateEntries(g.agentApprovalState, ledgerKeyPrefix)
		g.agentApprovalStateMu.Unlock()
		g.recordAgentReplayCheck(metricRoute, "agent_approval_id", "rejected", "duplicate")
		g.recordAgentReplayLedgerState(metricRoute, "agent_approval_id", entries, maxEntries)
		return coreerrors.NewCodeError(coreerrors.CodeConflict, "agent approval id was already accepted within replay window", nil)
	}
	evicted := limitAgentReplayStateEntries(g.agentApprovalState, ledgerKeyPrefix, maxEntries)
	g.agentApprovalState[key] = now.Add(window)
	entries := countAgentReplayStateEntries(g.agentApprovalState, ledgerKeyPrefix)
	g.agentApprovalStateMu.Unlock()
	g.recordAgentReplayCheck(metricRoute, "agent_approval_id", "accepted", "valid")
	g.recordAgentReplayEvictions(metricRoute, "agent_approval_id", evicted)
	g.recordAgentReplayLedgerState(metricRoute, "agent_approval_id", entries, maxEntries)
	return nil
}

func agentApprovalReplayEnabled(route config.RouterConfig) bool {
	return route.RejectDuplicateAgentApprovalID || strings.TrimSpace(route.AgentApprovalIDReplayWindow) != ""
}

func agentApprovalReplayWindow(route config.RouterConfig) time.Duration {
	value := strings.TrimSpace(route.AgentApprovalIDReplayWindow)
	if value == "" {
		return defaultAgentApprovalReplayWindow
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed <= 0 {
		return defaultAgentApprovalReplayWindow
	}
	return parsed
}

func agentApprovalReplayMaxEntries(route config.RouterConfig) int {
	if route.AgentApprovalIDReplayMaxEntries > 0 {
		return route.AgentApprovalIDReplayMaxEntries
	}
	return defaultAgentReplayMaxEntries
}

func agentApprovalReplayKey(req *http.Request, route config.RouterConfig, approvalID string) string {
	return agentReplayRouteKeyPrefix(req, route) + strings.TrimSpace(approvalID)
}

func pruneExpiredAgentReplayState(state map[string]time.Time, now time.Time) {
	for storedKey, expiresAt := range state {
		if !expiresAt.After(now) {
			delete(state, storedKey)
		}
	}
}

func (g *Gateway) recordAgentReplayEvictions(routeLabel string, kind string, count int) {
	if g == nil || g.metrics == nil || count <= 0 {
		return
	}
	for i := 0; i < count; i++ {
		g.metrics.RecordAgentReplayEviction(routeLabel, kind)
	}
}

func (g *Gateway) recordAgentReplayCheck(routeLabel string, kind string, outcome string, reason string) {
	if g == nil || g.metrics == nil {
		return
	}
	g.metrics.RecordAgentReplayCheck(routeLabel, kind, outcome, reason)
}

func (g *Gateway) recordAgentReplayLedgerState(routeLabel string, kind string, entries int, maxEntries int) {
	if g == nil || g.metrics == nil {
		return
	}
	g.metrics.SetAgentReplayLedgerState(routeLabel, kind, entries, maxEntries)
}

func limitAgentReplayStateEntries(state map[string]time.Time, routeKeyPrefix string, maxEntries int) int {
	if maxEntries <= 0 {
		return 0
	}
	evicted := 0
	for {
		count := 0
		oldestKey := ""
		var oldestExpiry time.Time
		for storedKey, expiresAt := range state {
			if !strings.HasPrefix(storedKey, routeKeyPrefix) {
				continue
			}
			count++
			if oldestKey == "" || expiresAt.Before(oldestExpiry) {
				oldestKey = storedKey
				oldestExpiry = expiresAt
			}
		}
		if count < maxEntries || oldestKey == "" {
			return evicted
		}
		delete(state, oldestKey)
		evicted++
	}
}

func countAgentReplayStateEntries(state map[string]time.Time, routeKeyPrefix string) int {
	count := 0
	for storedKey := range state {
		if strings.HasPrefix(storedKey, routeKeyPrefix) {
			count++
		}
	}
	return count
}

func agentApprovalReplayPolicyStatusReason(err error) (int, string) {
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "missing required agent approval id") {
		return http.StatusBadRequest, "agent_approval"
	}
	return http.StatusConflict, "agent_approval_replay"
}

func enforceAllowedModels(req *http.Request, route config.RouterConfig) error {
	route = graphQLOperationAIRequestRoute(route, req)
	if req == nil || len(route.AllowedModels) == 0 {
		return nil
	}
	payload, err := routeJSONPayload(req, "request model field is missing")
	if err != nil {
		return err
	}
	modelField := strings.TrimSpace(route.ModelField)
	if modelField == "" {
		modelField = "model"
	}
	model, ok := nestedJSONStringValue(payload, modelField)
	if !ok || strings.TrimSpace(model) == "" {
		return coreerrors.NewRequiredFieldError("request model field is missing")
	}
	for _, allowed := range route.AllowedModels {
		if strings.EqualFold(strings.TrimSpace(allowed), strings.TrimSpace(model)) {
			return nil
		}
	}
	return coreerrors.NewCodeError(coreerrors.CodeValidationError, "requested model is not allowed", nil)
}

func enforceAllowedTools(req *http.Request, route config.RouterConfig) error {
	route = graphQLOperationAIRequestRoute(route, req)
	if req == nil || len(route.AllowedToolNames) == 0 {
		return nil
	}
	payload, err := routeJSONPayload(req, "request tool field is missing")
	if err != nil {
		return err
	}
	toolField := strings.TrimSpace(route.ToolField)
	if toolField == "" {
		toolField = "tools[].name"
	}
	toolNames := nestedJSONStringValues(payload, toolField)
	if len(toolNames) == 0 {
		return coreerrors.NewRequiredFieldError("request tool field is missing")
	}

	allowed := make(map[string]struct{}, len(route.AllowedToolNames))
	for _, name := range route.AllowedToolNames {
		normalized := strings.ToLower(strings.TrimSpace(name))
		if normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}
	for _, toolName := range toolNames {
		if _, ok := allowed[strings.ToLower(strings.TrimSpace(toolName))]; !ok {
			return coreerrors.NewCodeError(coreerrors.CodeValidationError, "requested tool is not allowed", nil)
		}
	}
	return nil
}

func enforceTokenBudgets(req *http.Request, route config.RouterConfig) error {
	route = graphQLOperationAIRequestRoute(route, req)
	if req == nil || (route.MaxInputTokens <= 0 && route.MaxOutputTokens <= 0) {
		return nil
	}
	payload, err := routeJSONPayload(req, "request token field is missing")
	if err != nil {
		return err
	}
	if route.MaxInputTokens > 0 {
		field := strings.TrimSpace(route.InputTokensField)
		if field == "" {
			field = "max_prompt_tokens"
		}
		value, ok := nestedJSONIntValue(payload, field)
		if !ok {
			return coreerrors.NewRequiredFieldError("request input token field is missing")
		}
		if value > route.MaxInputTokens {
			return coreerrors.NewCodeError(coreerrors.CodeValidationError, "requested input token budget exceeds allowed maximum", nil)
		}
	}
	if route.MaxOutputTokens > 0 {
		field := strings.TrimSpace(route.OutputTokensField)
		if field == "" {
			field = "max_tokens"
		}
		value, ok := nestedJSONIntValue(payload, field)
		if !ok {
			return coreerrors.NewRequiredFieldError("request output token field is missing")
		}
		if value > route.MaxOutputTokens {
			return coreerrors.NewCodeError(coreerrors.CodeValidationError, "requested output token budget exceeds allowed maximum", nil)
		}
	}
	return nil
}

func enforceConversationBudgets(req *http.Request, route config.RouterConfig) error {
	route = graphQLOperationAIRequestRoute(route, req)
	if req == nil || (route.MaxMessages <= 0 && route.MaxToolCalls <= 0) {
		return nil
	}
	payload, err := routeJSONPayload(req, "request conversation field is missing")
	if err != nil {
		return err
	}
	if route.MaxMessages > 0 {
		field := strings.TrimSpace(route.MessagesField)
		if field == "" {
			field = "messages"
		}
		count, ok := nestedJSONArrayLength(payload, field)
		if !ok {
			return coreerrors.NewRequiredFieldError("request messages field is missing")
		}
		if count > route.MaxMessages {
			return coreerrors.NewCodeError(coreerrors.CodeValidationError, "request message count exceeds allowed maximum", nil)
		}
	}
	if route.MaxToolCalls > 0 {
		field := strings.TrimSpace(route.ToolCallsField)
		if field == "" {
			field = "tools"
		}
		count, ok := nestedJSONArrayLength(payload, field)
		if !ok {
			return coreerrors.NewRequiredFieldError("request tool calls field is missing")
		}
		if count > route.MaxToolCalls {
			return coreerrors.NewCodeError(coreerrors.CodeValidationError, "request tool call count exceeds allowed maximum", nil)
		}
	}
	return nil
}

func routeJSONPayload(req *http.Request, missingMessage string) (map[string]interface{}, error) {
	contentType := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Type")))
	if contentType != "" && !strings.Contains(contentType, "application/json") && !strings.Contains(contentType, "+json") {
		return nil, coreerrors.NewRequiredFieldError(missingMessage)
	}
	bodyBytes, err := cloneRequestBody(req)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		return nil, coreerrors.NewRequiredFieldError(missingMessage)
	}

	var payload map[string]interface{}
	if err := json.Unmarshal(bodyBytes, &payload); err != nil {
		return nil, coreerrors.NewRequiredFieldError(missingMessage)
	}
	return payload, nil
}
