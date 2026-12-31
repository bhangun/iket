package api

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

type enrollmentTokenRecord struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	TokenHash         string    `json:"token_hash"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	UsedAt            time.Time `json:"used_at,omitempty"`
	ServerURL         string    `json:"server_url,omitempty"`
	EnrollURL         string    `json:"enroll_url,omitempty"`
	ClientCN          string    `json:"client_cn,omitempty"`
	InstanceID        string    `json:"instance_id,omitempty"`
	ServerFingerprint string    `json:"server_fingerprint,omitempty"`
}

func loadManagedCertificates() ([]map[string]interface{}, error) {
	return loadManagedCertificatesWithStore(defaultManagementAdminStore())
}

func (api *ManagementAPI) loadManagedCertificates() ([]map[string]interface{}, error) {
	return loadManagedCertificatesWithStore(api.effectiveAdminStore())
}

func loadManagedCertificatesWithStore(store AdminStore) ([]map[string]interface{}, error) {
	records, err := listAdminJSONRecordValues[map[string]interface{}](store, AdminCollectionCertificates)
	if err != nil {
		return nil, err
	}
	return records, nil
}

func saveManagedCertificate(name, certType, certPEM, keyPEM string) (map[string]interface{}, error) {
	return saveManagedCertificateWithStore(defaultManagementAdminStore(), name, certType, certPEM, keyPEM)
}

func (api *ManagementAPI) saveManagedCertificate(name, certType, certPEM, keyPEM string) (map[string]interface{}, error) {
	return saveManagedCertificateWithStore(api.effectiveAdminStore(), name, certType, certPEM, keyPEM)
}

func saveManagedCertificateWithStore(store AdminStore, name, certType, certPEM, keyPEM string) (map[string]interface{}, error) {
	if name == "" || certPEM == "" {
		return nil, fmt.Errorf("name and cert_pem are required")
	}
	store = adminStoreOrDefault(store)
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, fmt.Errorf("invalid cert_pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid certificate: %w", err)
	}
	sum := sha1.Sum([]byte(name + cert.Subject.String() + time.Now().String()))
	id := fmt.Sprintf("%x", sum[:6])
	meta := map[string]interface{}{
		"id":          id,
		"name":        name,
		"type":        certType,
		"subject":     cert.Subject.String(),
		"issuer":      cert.Issuer.String(),
		"valid_from":  cert.NotBefore,
		"valid_until": cert.NotAfter,
		"status":      "valid",
		"cert_pem":    certPEM,
	}
	if keyPEM != "" {
		meta["key_pem"] = keyPEM
	}
	if _, err := store.WriteJSONRecord(AdminCollectionCertificates, id, meta); err != nil {
		return nil, err
	}
	return meta, nil
}

func deleteManagedCertificate(id string) error {
	return deleteManagedCertificateWithStore(defaultManagementAdminStore(), id)
}

func (api *ManagementAPI) deleteManagedCertificate(id string) error {
	return deleteManagedCertificateWithStore(api.effectiveAdminStore(), id)
}

func deleteManagedCertificateWithStore(store AdminStore, id string) error {
	store = adminStoreOrDefault(store)
	if err := store.RemoveJSONRecord(AdminCollectionCertificates, id); err != nil {
		if isAdminRecordNotFound(err) {
			return coreerrors.New(coreerrors.CodeCertificateNotFound, "Certificate not found")
		}
		return err
	}
	return nil
}

func saveEnrollmentTokenRecord(record enrollmentTokenRecord) error {
	return saveEnrollmentTokenRecordWithStore(defaultManagementAdminStore(), record)
}

func (api *ManagementAPI) saveEnrollmentTokenRecord(record enrollmentTokenRecord) error {
	return saveEnrollmentTokenRecordWithStore(api.effectiveAdminStore(), record)
}

func saveEnrollmentTokenRecordWithStore(store AdminStore, record enrollmentTokenRecord) error {
	store = adminStoreOrDefault(store)
	_, err := store.WriteJSONRecord(AdminCollectionEnrollmentTokens, record.ID, record)
	return err
}

func loadEnrollmentTokenRecord(id string) (*enrollmentTokenRecord, error) {
	return loadEnrollmentTokenRecordWithStore(defaultManagementAdminStore(), id)
}

func (api *ManagementAPI) loadEnrollmentTokenRecord(id string) (*enrollmentTokenRecord, error) {
	return loadEnrollmentTokenRecordWithStore(api.effectiveAdminStore(), id)
}

func loadEnrollmentTokenRecordWithStore(store AdminStore, id string) (*enrollmentTokenRecord, error) {
	id, err := normalizeEnrollmentTokenRecordID(id)
	if err != nil {
		return nil, err
	}
	record, err := readAdminJSONRecordValue[enrollmentTokenRecord](store, AdminCollectionEnrollmentTokens, id)
	if err != nil {
		if isAdminRecordNotFound(err) {
			return nil, enrollmentTokenNotFoundError()
		}
		return nil, err
	}
	return record, nil
}

func listEnrollmentTokenRecords() ([]enrollmentTokenRecord, error) {
	return listEnrollmentTokenRecordsWithStore(defaultManagementAdminStore())
}

func (api *ManagementAPI) listEnrollmentTokenRecords() ([]enrollmentTokenRecord, error) {
	return listEnrollmentTokenRecordsWithStore(api.effectiveAdminStore())
}

func listEnrollmentTokenRecordsWithStore(store AdminStore) ([]enrollmentTokenRecord, error) {
	return listAdminJSONRecordValues[enrollmentTokenRecord](store, AdminCollectionEnrollmentTokens)
}

func deleteEnrollmentTokenRecord(id string) error {
	return deleteEnrollmentTokenRecordWithStore(defaultManagementAdminStore(), id)
}

func (api *ManagementAPI) deleteEnrollmentTokenRecord(id string) error {
	return deleteEnrollmentTokenRecordWithStore(api.effectiveAdminStore(), id)
}

func deleteEnrollmentTokenRecordWithStore(store AdminStore, id string) error {
	id, err := normalizeEnrollmentTokenRecordID(id)
	if err != nil {
		return err
	}
	store = adminStoreOrDefault(store)
	if err := store.RemoveJSONRecord(AdminCollectionEnrollmentTokens, id); err != nil {
		if isAdminRecordNotFound(err) {
			return enrollmentTokenNotFoundError()
		}
		return err
	}
	return nil
}

func normalizeEnrollmentTokenRecordID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if !isEnrollmentTokenComponent(id) {
		return "", enrollmentTokenNotFoundError()
	}
	return id, nil
}

func enrollmentTokenNotFoundError() error {
	return coreerrors.New(coreerrors.CodeEnrollmentTokenNotFound, "Enrollment token not found")
}

func isActiveEnrollmentToken(record enrollmentTokenRecord, now time.Time) bool {
	return record.UsedAt.IsZero() && now.Before(record.ExpiresAt)
}
