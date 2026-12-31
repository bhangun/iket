package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/core/gateway"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/gorilla/mux"
)

func (api *ManagementAPI) listCertificates(w http.ResponseWriter, r *http.Request) {
	certificates, err := api.loadManagedCertificates()
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to load certificates", err), http.StatusInternalServerError)
		return
	}

	response := map[string]interface{}{
		"certificates": certificates,
	}
	api.writeJSON(w, response)
}

func (api *ManagementAPI) uploadCertificate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := decodeLimitedManagementJSONBody(w, r, maxCertificateUploadRequestBytes, &req); err != nil {
		err = managementPayloadDecodeError(err, coreerrors.CodeCertificateInvalidPayload, "Invalid certificate payload")
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	meta, err := api.saveManagedCertificate(req.Name, req.Type, req.CertPEM, req.KeyPEM)
	if err != nil {
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}

	response := APIResponse{
		Success: true,
		Message: "Certificate uploaded successfully",
		Data: map[string]interface{}{
			"certificate_id": meta["id"],
		},
	}
	api.writeJSON(w, response)
}

func (api *ManagementAPI) createEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		TTLMinute int    `json:"ttl_minutes"`
		ServerURL string `json:"server_url"`
		EnrollURL string `json:"enroll_url"`
		ClientCN  string `json:"client_cn"`
	}
	if err := decodeLimitedManagementJSONBody(w, r, maxEnrollmentTokenCreateRequestBytes, &req); err != nil {
		err = managementPayloadDecodeError(err, coreerrors.CodeEnrollmentTokenInvalidPayload, "Invalid enrollment token payload")
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}

	if strings.TrimSpace(req.Name) == "" {
		req.Name = "iket"
	}
	if req.TTLMinute <= 0 {
		req.TTLMinute = 15
	}
	if req.TTLMinute > 1440 {
		api.writeManagedError(w, managedValidationError("ttl_minutes must be between 1 and 1440", nil), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.ClientCN) == "" {
		req.ClientCN = sanitizedClientCommonName(req.Name)
	} else {
		req.ClientCN = sanitizedClientCommonName(req.ClientCN)
	}
	serverURL, err := normalizeEnrollmentMetadataURL("server_url", req.ServerURL)
	if err != nil {
		api.writeManagedError(w, managedValidationError(err.Error(), nil), http.StatusBadRequest)
		return
	}
	enrollURL, err := normalizeEnrollmentMetadataURL("enroll_url", req.EnrollURL)
	if err != nil {
		api.writeManagedError(w, managedValidationError(err.Error(), nil), http.StatusBadRequest)
		return
	}
	tlsCfg, err := api.enrollmentTLSConfig()
	if err != nil {
		api.writeManagedError(w, err, http.StatusInternalServerError)
		return
	}

	existing, err := api.listEnrollmentTokenRecords()
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to inspect enrollment tokens", err), http.StatusInternalServerError)
		return
	}
	activeCount := 0
	now := time.Now().UTC()
	for _, record := range existing {
		if isActiveEnrollmentToken(record, now) {
			activeCount++
		}
	}
	maxActive := tlsCfg.EffectiveEnrollmentMaxActive()
	if activeCount >= maxActive {
		api.writeManagedError(w, managedError(coreerrors.CodeEnrollmentTokenLimitReached, fmt.Sprintf("active enrollment token limit reached (%d)", maxActive), nil), http.StatusConflict)
		return
	}

	caKey, caCert, caPEM, err := loadEnrollmentCA(tlsCfg)
	if err != nil {
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	_ = caKey
	caFingerprint := enrollmentCertificateFingerprint(caCert)
	identity, err := api.getOrCreateInstanceIdentity()
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to load instance identity", err), http.StatusInternalServerError)
		return
	}

	id, err := randomHex(6)
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to generate enrollment token", err), http.StatusInternalServerError)
		return
	}
	secret, err := randomHex(16)
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to generate enrollment token", err), http.StatusInternalServerError)
		return
	}

	record := enrollmentTokenRecord{
		ID:                id,
		Name:              req.Name,
		TokenHash:         hashEnrollmentSecret(secret),
		CreatedAt:         time.Now().UTC(),
		ExpiresAt:         time.Now().UTC().Add(time.Duration(req.TTLMinute) * time.Minute),
		ServerURL:         serverURL,
		EnrollURL:         enrollURL,
		ClientCN:          req.ClientCN,
		InstanceID:        identity.InstanceID,
		ServerFingerprint: caFingerprint,
	}
	if err := api.saveEnrollmentTokenRecord(record); err != nil {
		api.writeManagedError(w, managedConfigError("Failed to persist enrollment token", err), http.StatusInternalServerError)
		return
	}

	api.logger.Info("Enrollment token created",
		logging.String("event", "enrollment_token_created"),
		logging.String("token_id", id),
		logging.String("token_name", req.Name),
		logging.String("client_cn", req.ClientCN),
		logging.String("client_ip", gateway.GetClientIP(r)),
		logging.Int("ttl_minutes", req.TTLMinute),
		logging.Int("active_tokens", activeCount+1),
	)
	api.emitEnrollmentTokenLifecycleEvent("enrollment.token_created", r, record, map[string]interface{}{
		"ttl_minutes":   req.TTLMinute,
		"active_tokens": activeCount + 1,
	})

	api.writeJSON(w, APIResponse{
		Success: true,
		Data: enrollmentTokenCreateResponseData{
			ID:                id,
			Name:              req.Name,
			Token:             id + "." + secret,
			ExpiresAt:         record.ExpiresAt,
			ServerURL:         record.ServerURL,
			EnrollURL:         record.EnrollURL,
			ClientCN:          record.ClientCN,
			CAPEM:             string(caPEM),
			InstanceID:        identity.InstanceID,
			ServerFingerprint: caFingerprint,
		},
	})
}

func (api *ManagementAPI) enrollClientCertificate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token     string `json:"token"`
		Name      string `json:"name"`
		CSRPEM    string `json:"csr_pem"`
		ServerURL string `json:"server_url"`
	}
	if err := decodeLimitedManagementJSONBody(w, r, maxEnrollmentRedeemRequestBytes, &req); err != nil {
		err = managementPayloadDecodeError(err, coreerrors.CodeEnrollmentRequestInvalid, "Invalid enrollment request")
		api.auditEnrollmentTokenRedeemFailure(r, "", err)
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}

	id, secret, err := parseEnrollmentToken(req.Token)
	if err != nil {
		api.auditEnrollmentTokenRedeemFailure(r, id, err)
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.CSRPEM) == "" {
		err = managedRequiredFieldError("csr_pem is required")
		api.auditEnrollmentTokenRedeemFailure(r, id, err)
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	serverURLOverride, err := normalizeEnrollmentMetadataURL("server_url", req.ServerURL)
	if err != nil {
		err = managedValidationError(err.Error(), nil)
		api.auditEnrollmentTokenRedeemFailure(r, id, err)
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	var (
		record         *enrollmentTokenRecord
		identity       *managementInstanceIdentityRecord
		caPEM          []byte
		caFingerprint  string
		commonName     string
		certPEM        []byte
		certSubject    string
		certValidUntil time.Time
	)
	if err := api.withEnrollmentTokenRecordLock(id, func() error {
		loadedRecord, err := api.loadEnrollmentTokenRecord(id)
		if err != nil {
			return err
		}
		if err := validateEnrollmentTokenRedeemable(loadedRecord, secret, time.Now().UTC()); err != nil {
			return err
		}

		tlsCfg, err := api.enrollmentTLSConfig()
		if err != nil {
			return err
		}
		caKey, caCert, loadedCAPEM, err := loadEnrollmentCA(tlsCfg)
		if err != nil {
			return managedError(coreerrors.CodeConfigInvalid, err.Error(), err)
		}
		loadedCAFingerprint := enrollmentCertificateFingerprint(caCert)
		loadedIdentity, err := api.getOrCreateInstanceIdentity()
		if err != nil {
			return managedConfigError("Failed to load instance identity", err)
		}
		if err := validateEnrollmentTokenIssuedIdentity(loadedRecord, loadedIdentity, loadedCAFingerprint); err != nil {
			return err
		}

		redeemCommonName := sanitizedClientCommonName(firstNonEmpty(loadedRecord.ClientCN, req.Name, loadedRecord.Name, "iket"))
		signedCertPEM, signedCert, err := signEnrollmentCSR([]byte(req.CSRPEM), redeemCommonName, caKey, caCert)
		if err != nil {
			return managedError(coreerrors.CodeCSRInvalid, "Failed to sign CSR", err)
		}

		loadedRecord.UsedAt = time.Now().UTC()
		if serverURLOverride != "" {
			loadedRecord.ServerURL = serverURLOverride
		}
		if err := api.saveEnrollmentTokenRecord(*loadedRecord); err != nil {
			return managedConfigError("Failed to finalize enrollment token", err)
		}

		record = loadedRecord
		identity = loadedIdentity
		caPEM = loadedCAPEM
		caFingerprint = loadedCAFingerprint
		commonName = redeemCommonName
		certPEM = signedCertPEM
		certSubject = signedCert.Subject.String()
		certValidUntil = signedCert.NotAfter
		return nil
	}); err != nil {
		api.writeEnrollmentTokenRedeemError(w, r, id, err)
		return
	}

	api.logger.Info("Enrollment token redeemed",
		logging.String("event", "enrollment_token_redeemed"),
		logging.String("token_id", record.ID),
		logging.String("token_name", record.Name),
		logging.String("client_cn", commonName),
		logging.String("client_ip", gateway.GetClientIP(r)),
	)
	api.emitEnrollmentTokenLifecycleEvent("enrollment.token_redeemed", r, *record, map[string]interface{}{
		"client_cn":   commonName,
		"subject":     certSubject,
		"valid_until": certValidUntil,
	})

	api.writeJSON(w, APIResponse{
		Success: true,
		Data: enrollmentTokenRedeemResponseData{
			CertPEM:           string(certPEM),
			CAPEM:             string(caPEM),
			ServerURL:         record.ServerURL,
			Subject:           certSubject,
			ValidUntil:        certValidUntil,
			InstanceID:        identity.InstanceID,
			ServerFingerprint: caFingerprint,
		},
	})
}

func validateEnrollmentTokenIssuedIdentity(record *enrollmentTokenRecord, identity *managementInstanceIdentityRecord, serverFingerprint string) error {
	if record == nil {
		return nil
	}
	if expected := strings.TrimSpace(record.InstanceID); expected != "" {
		actual := ""
		if identity != nil {
			actual = strings.TrimSpace(identity.InstanceID)
		}
		if actual == "" {
			return managedError(coreerrors.CodeConflict, "Enrollment token was issued with an instance_id, but the current instance identity is unavailable", nil)
		}
		if actual != expected {
			return managedError(coreerrors.CodeConflict, fmt.Sprintf("Enrollment token was issued for instance %s, but the current instance is %s", expected, actual), nil)
		}
	}
	if expected := normalizeEnrollmentMetadataFingerprint(record.ServerFingerprint); expected != "" {
		actual := normalizeEnrollmentMetadataFingerprint(serverFingerprint)
		if actual == "" {
			return managedError(coreerrors.CodeConflict, "Enrollment token was issued with a server_fingerprint, but the current server fingerprint is unavailable", nil)
		}
		if actual != expected {
			return managedError(coreerrors.CodeConflict, fmt.Sprintf("Enrollment token was issued for server fingerprint %s, but the current fingerprint is %s", expected, actual), nil)
		}
	}
	return nil
}

func validateEnrollmentTokenRedeemable(record *enrollmentTokenRecord, secret string, now time.Time) error {
	if record == nil {
		return coreerrors.New(coreerrors.CodeEnrollmentTokenNotFound, "Enrollment token not found")
	}
	if !enrollmentSecretHashMatches(record.TokenHash, secret) {
		return managedError(coreerrors.CodeEnrollmentTokenInvalid, "Invalid enrollment token", nil)
	}
	if !record.UsedAt.IsZero() {
		return managedError(coreerrors.CodeEnrollmentTokenAlreadyUsed, "Enrollment token has already been used", nil)
	}
	if !now.Before(record.ExpiresAt) {
		return managedError(coreerrors.CodeEnrollmentTokenExpired, "Enrollment token has expired", nil)
	}
	return nil
}

func (api *ManagementAPI) withEnrollmentTokenRecordLock(id string, fn func() error) error {
	return api.withAdminJSONRecordLock(AdminCollectionEnrollmentTokens, id, fn)
}

func (api *ManagementAPI) writeEnrollmentTokenRedeemError(w http.ResponseWriter, r *http.Request, tokenID string, err error) {
	if err == nil {
		return
	}
	api.auditEnrollmentTokenRedeemFailure(r, tokenID, err)
	if errors.Is(err, errAdminRecordLockBusy) {
		api.writeManagedError(w, managedError(coreerrors.CodeConflict, "Enrollment token is currently locked by another redemption", err), http.StatusConflict)
		return
	}
	code := coreerrors.CodeOf(err)
	if code != "" {
		api.writeManagedError(w, err, coreerrors.HTTPStatusForCode(code))
		return
	}
	api.writeManagedError(w, managedConfigError("Failed to redeem enrollment token", err), http.StatusInternalServerError)
}

func (api *ManagementAPI) auditEnrollmentTokenRedeemFailure(r *http.Request, tokenID string, err error) {
	if err == nil {
		return
	}
	code := coreerrors.CodeOf(err)
	if code == "" {
		code = coreerrors.CodeInternalError
	}
	message := gatewayErrorMessage(err)
	clientIP := gateway.GetClientIP(r)
	tokenID = strings.TrimSpace(tokenID)
	data := map[string]interface{}{
		"token_id":  tokenID,
		"reason":    code,
		"message":   message,
		"client_ip": clientIP,
	}
	if details := enrollmentFailureAuditDetails(err); len(details) > 0 {
		data["details"] = details
	}

	if api != nil && api.logger != nil {
		api.logger.Warn("Enrollment token redeem failed",
			logging.String("event", "enrollment_token_redeem_failed"),
			logging.String("token_id", tokenID),
			logging.String("reason", code),
			logging.String("message", message),
			logging.String("client_ip", clientIP),
		)
	}
	api.emitManagementEvent(managementWebhookEvent{
		Event:      "enrollment.token_redeem_failed",
		OccurredAt: time.Now().UTC(),
		Data:       data,
	})
}

func enrollmentFailureAuditDetails(err error) map[string]interface{} {
	details := gatewayErrorDetails(err)
	if len(details) == 0 {
		return nil
	}
	safe := map[string]interface{}{}
	if issue := enrollmentFailureAuditStringDetail(details, "issue"); issue != "" {
		safe["issue"] = issue
	}
	if field := enrollmentFailureAuditStringDetail(details, "field"); field != "" {
		safe["field"] = field
	}
	if len(safe) == 0 {
		return nil
	}
	return safe
}

func enrollmentFailureAuditStringDetail(details map[string]interface{}, key string) string {
	value, ok := details[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(value)
}

func (api *ManagementAPI) emitEnrollmentTokenLifecycleEvent(event string, r *http.Request, record enrollmentTokenRecord, extra map[string]interface{}) {
	data := map[string]interface{}{
		"token_id":   strings.TrimSpace(record.ID),
		"token_name": strings.TrimSpace(record.Name),
		"client_ip":  gateway.GetClientIP(r),
	}
	if clientCN := strings.TrimSpace(record.ClientCN); clientCN != "" {
		data["client_cn"] = clientCN
	}
	if instanceID := strings.TrimSpace(record.InstanceID); instanceID != "" {
		data["instance_id"] = instanceID
	}
	if fingerprint := strings.TrimSpace(record.ServerFingerprint); fingerprint != "" {
		data["server_fingerprint"] = fingerprint
	}
	if !record.CreatedAt.IsZero() {
		data["created_at"] = record.CreatedAt
	}
	if !record.ExpiresAt.IsZero() {
		data["expires_at"] = record.ExpiresAt
	}
	if !record.UsedAt.IsZero() {
		data["used_at"] = record.UsedAt
	}
	for key, value := range extra {
		data[key] = value
	}
	api.emitManagementEvent(managementWebhookEvent{
		Event:      strings.TrimSpace(event),
		OccurredAt: time.Now().UTC(),
		Data:       data,
	})
}

func normalizeEnrollmentMetadataFingerprint(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, " ", "")
	return value
}

func (api *ManagementAPI) listEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	tlsCfg, err := api.enrollmentTLSConfig()
	if err != nil {
		api.writeManagedError(w, err, http.StatusInternalServerError)
		return
	}
	records, err := api.listEnrollmentTokenRecords()
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to list enrollment tokens", err), http.StatusInternalServerError)
		return
	}
	caFingerprint := enrollmentCertificateFingerprintFromFile(tlsCfg.ClientCAFile)
	identity, err := api.getOrCreateInstanceIdentity()
	if err != nil {
		api.writeManagedError(w, managedConfigError("Failed to load instance identity", err), http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	items := make([]enrollmentTokenListRecordResponseData, 0, len(records))
	activeCount := 0
	for _, record := range records {
		active := isActiveEnrollmentToken(record, now)
		if active {
			activeCount++
		}
		recordInstanceID := strings.TrimSpace(firstNonEmpty(record.InstanceID, identity.InstanceID))
		recordFingerprint := strings.TrimSpace(firstNonEmpty(record.ServerFingerprint, caFingerprint))
		items = append(items, enrollmentTokenListRecordResponseData{
			ID:                record.ID,
			Name:              record.Name,
			CreatedAt:         record.CreatedAt,
			ExpiresAt:         record.ExpiresAt,
			UsedAt:            record.UsedAt,
			ServerURL:         record.ServerURL,
			EnrollURL:         record.EnrollURL,
			ClientCN:          record.ClientCN,
			Active:            active,
			InstanceID:        recordInstanceID,
			ServerFingerprint: recordFingerprint,
		})
	}
	api.writeJSON(w, enrollmentTokenListResponseData{
		Tokens:            items,
		InstanceID:        identity.InstanceID,
		ServerFingerprint: caFingerprint,
		ActiveCount:       activeCount,
		MaxActiveAllowed:  tlsCfg.EffectiveEnrollmentMaxActive(),
	})
}

func (api *ManagementAPI) revokeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	record, err := api.loadEnrollmentTokenRecord(id)
	if err != nil {
		api.writeManagedError(w, err, http.StatusNotFound)
		return
	}
	if err := api.deleteEnrollmentTokenRecord(id); err != nil {
		api.writeManagedError(w, managedConfigError("Failed to revoke enrollment token", err), http.StatusInternalServerError)
		return
	}

	api.logger.Info("Enrollment token revoked",
		logging.String("event", "enrollment_token_revoked"),
		logging.String("token_id", id),
		logging.String("token_name", record.Name),
		logging.String("client_ip", gateway.GetClientIP(r)),
	)
	api.emitEnrollmentTokenLifecycleEvent("enrollment.token_revoked", r, *record, nil)

	api.writeJSON(w, APIResponse{
		Success: true,
		Message: "Enrollment token revoked",
		Data: enrollmentTokenRevokeResponseData{
			ID:   id,
			Name: record.Name,
		},
	})
}

func (api *ManagementAPI) deleteCertificate(w http.ResponseWriter, r *http.Request) {
	if err := api.deleteManagedCertificate(mux.Vars(r)["id"]); err != nil {
		api.writeManagedError(w, err, http.StatusNotFound)
		return
	}

	response := APIResponse{
		Success: true,
		Message: "Certificate deleted successfully",
	}
	api.writeJSON(w, response)
}
