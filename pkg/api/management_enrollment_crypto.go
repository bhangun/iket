package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

const maxEnrollmentTokenComponentLength = 128

func parseEnrollmentToken(token string) (string, string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	id := ""
	if len(parts) >= 2 && isEnrollmentTokenComponent(parts[0]) {
		id = parts[0]
	}
	if len(parts) != 2 || !isEnrollmentTokenComponent(parts[0]) || !isEnrollmentTokenComponent(parts[1]) {
		return id, "", coreerrors.New(coreerrors.CodeEnrollmentTokenInvalid, "Invalid enrollment token")
	}
	return parts[0], parts[1], nil
}

func isEnrollmentTokenComponent(value string) bool {
	if value == "" || len(value) > maxEnrollmentTokenComponentLength {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

func hashEnrollmentSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func enrollmentSecretHashMatches(expectedHash, secret string) bool {
	expected, err := hex.DecodeString(strings.TrimSpace(expectedHash))
	if err != nil || len(expected) != sha256.Size {
		return false
	}
	actual := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(expected, actual[:]) == 1
}

func enrollmentCertificateFingerprint(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func enrollmentCertificateFingerprintFromFile(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	certPEM, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return enrollmentCertificateFingerprint(cert)
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func loadEnrollmentCA(tlsCfg config.TLSConfig) (*rsa.PrivateKey, *x509.Certificate, []byte, error) {
	caPath := strings.TrimSpace(tlsCfg.ClientCAFile)
	if caPath == "" {
		return nil, nil, nil, fmt.Errorf("client CA is not configured")
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil, nil, err
	}
	caCert, err := parseEnrollmentCACertificatePEM(caPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := validateEnrollmentSigningCA(caCert, time.Now().UTC()); err != nil {
		return nil, nil, nil, err
	}

	caKeyPath := filepath.Join(filepath.Dir(caPath), "ca.key")
	caKeyPEM, err := os.ReadFile(caKeyPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("ca.key not found next to %s; enrollment requires a locally managed CA", caPath)
		}
		return nil, nil, nil, err
	}
	caKey, err := parseEnrollmentCAPrivateKeyPEM(caKeyPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := validateEnrollmentCAKeyPair(caCert, caKey); err != nil {
		return nil, nil, nil, err
	}
	return caKey, caCert, caPEM, nil
}

func parseEnrollmentCACertificatePEM(caPEM []byte) (*x509.Certificate, error) {
	caBlock, rest := pem.Decode(caPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("invalid client CA certificate")
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("client CA certificate must contain exactly one certificate PEM block")
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return nil, err
	}
	return caCert, nil
}

func parseEnrollmentCAPrivateKeyPEM(caKeyPEM []byte) (*rsa.PrivateKey, error) {
	keyBlock, rest := pem.Decode(caKeyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("invalid ca private key")
	}
	if keyBlock.Type != "RSA PRIVATE KEY" {
		return nil, fmt.Errorf("invalid ca private key: expected RSA PRIVATE KEY PEM block")
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("ca private key must contain exactly one RSA PRIVATE KEY PEM block")
	}
	caKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	if err := caKey.Validate(); err != nil {
		return nil, fmt.Errorf("invalid ca private key: %w", err)
	}
	return caKey, nil
}

func validateEnrollmentSigningCA(caCert *x509.Certificate, now time.Time) error {
	if caCert == nil || !caCert.BasicConstraintsValid || !caCert.IsCA {
		return fmt.Errorf("client CA certificate must be a CA certificate")
	}
	if caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("client CA certificate must be allowed to sign certificates")
	}
	if now.Before(caCert.NotBefore) {
		return fmt.Errorf("client CA certificate is not valid yet")
	}
	if now.After(caCert.NotAfter) {
		return fmt.Errorf("client CA certificate is expired")
	}
	return nil
}

func validateEnrollmentCAKeyPair(caCert *x509.Certificate, caKey *rsa.PrivateKey) error {
	if caCert == nil || caKey == nil {
		return fmt.Errorf("client CA certificate and ca.key are required")
	}
	certPublicKey, ok := caCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("client CA certificate public key must be RSA")
	}
	if certPublicKey.E != caKey.PublicKey.E || certPublicKey.N.Cmp(caKey.PublicKey.N) != 0 {
		return fmt.Errorf("ca.key does not match client CA certificate")
	}
	return nil
}

func signEnrollmentCSR(csrPEM []byte, commonName string, caKey *rsa.PrivateKey, caCert *x509.Certificate) ([]byte, *x509.Certificate, error) {
	csr, err := parseEnrollmentCSRPEM(csrPEM)
	if err != nil {
		return nil, nil, err
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Iket"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}), cert, nil
}

func parseEnrollmentCSRPEM(csrPEM []byte) (*x509.CertificateRequest, error) {
	block, rest := pem.Decode(csrPEM)
	if block == nil {
		return nil, fmt.Errorf("invalid csr_pem")
	}
	if block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("csr_pem must contain a CERTIFICATE REQUEST PEM block")
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("csr_pem must contain exactly one certificate request PEM block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse csr_pem: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("verify csr_pem signature: %w", err)
	}
	return csr, nil
}
