package gateway

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"time"
)

func loadClientRevocationList(crlPath, caPath string) (map[string]struct{}, error) {
	if crlPath == "" {
		return nil, nil
	}
	if caPath == "" {
		return nil, fmt.Errorf("client CA file is required when a client CRL is configured")
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read client CA file for CRL verification: %w", err)
	}
	var caCerts []*x509.Certificate
	for len(caPEM) > 0 {
		block, rest := pem.Decode(caPEM)
		if block == nil {
			break
		}
		caPEM = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parse client CA certificate: %w", parseErr)
		}
		if cert.IsCA {
			caCerts = append(caCerts, cert)
		}
	}
	if len(caCerts) == 0 {
		return nil, fmt.Errorf("client CA file contains no CA certificates")
	}

	crlPEM, err := os.ReadFile(crlPath)
	if err != nil {
		return nil, fmt.Errorf("read client certificate revocation list: %w", err)
	}
	block, rest := pem.Decode(crlPEM)
	if block == nil || block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("invalid client certificate revocation list PEM")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse client certificate revocation list: %w", err)
	}
	now := time.Now()
	if crl.ThisUpdate.After(now) {
		return nil, fmt.Errorf("client certificate revocation list is not yet valid")
	}
	if crl.NextUpdate.IsZero() || !now.Before(crl.NextUpdate) {
		return nil, fmt.Errorf("client certificate revocation list is expired or has no nextUpdate")
	}
	var signatureValid bool
	for _, caCert := range caCerts {
		if crl.CheckSignatureFrom(caCert) == nil {
			signatureValid = true
			break
		}
	}
	if !signatureValid {
		return nil, fmt.Errorf("client certificate revocation list signature does not match a configured CA")
	}

	revoked := make(map[string]struct{}, len(crl.RevokedCertificateEntries)+len(crl.RevokedCertificates))
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber != nil {
			revoked[entry.SerialNumber.Text(16)] = struct{}{}
		}
	}
	for _, entry := range crl.RevokedCertificates {
		if entry.SerialNumber != nil {
			revoked[entry.SerialNumber.Text(16)] = struct{}{}
		}
	}
	return revoked, nil
}
