package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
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

const (
	enrollmentCertificateLifetime = 365 * 24 * time.Hour
	enrollmentClockSkew            = 5 * time.Minute
)

func parseEnrollmentToken(token string) (string, string, error) {
	parts := strings.SplitN(strings.TrimSpace(token), ".", 2)
	if len(parts) != 2 || !validEnrollmentTokenID(parts[0]) || parts[1] == "" {
		return "", "", coreerrors.New(coreerrors.CodeEnrollmentTokenInvalid, "Invalid enrollment token")
	}
	return parts[0], parts[1], nil
}

func hashEnrollmentSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func loadEnrollmentCA(tlsCfg config.TLSConfig) (*rsa.PrivateKey, *x509.Certificate, []byte, error) {
	if tlsCfg.ClientCAFile == "" {
		return nil, nil, nil, fmt.Errorf("client CA trust bundle is not configured")
	}
	trustPEM, err := os.ReadFile(tlsCfg.ClientCAFile)
	if err != nil {
		return nil, nil, nil, err
	}

	var trustedCAs []*x509.Certificate
	remaining := trustPEM
	for len(strings.TrimSpace(string(remaining))) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			return nil, nil, nil, fmt.Errorf("client CA trust bundle contains invalid PEM data")
		}
		remaining = rest
		if block.Type != "CERTIFICATE" {
			return nil, nil, nil, fmt.Errorf("client CA trust bundle contains unexpected PEM block %q", block.Type)
		}
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			return nil, nil, nil, fmt.Errorf("parse client CA trust certificate: %w", parseErr)
		}
		if cert.IsCA {
			trustedCAs = append(trustedCAs, cert)
		}
	}
	if len(trustedCAs) == 0 {
		return nil, nil, nil, fmt.Errorf("client CA trust bundle contains no CA certificates")
	}

	explicitIssuer := tlsCfg.EnrollmentCAFile != "" || tlsCfg.EnrollmentCAKeyFile != ""
	if explicitIssuer && (tlsCfg.EnrollmentCAFile == "" || tlsCfg.EnrollmentCAKeyFile == "") {
		return nil, nil, nil, fmt.Errorf("enrollmentCAFile and enrollmentCAKeyFile must be configured together")
	}

	var caCert *x509.Certificate
	caKeyPath := filepath.Join(filepath.Dir(tlsCfg.ClientCAFile), "ca.key")
	if explicitIssuer {
		issuerPEM, readErr := os.ReadFile(tlsCfg.EnrollmentCAFile)
		if readErr != nil {
			return nil, nil, nil, fmt.Errorf("read enrollment CA certificate: %w", readErr)
		}
		issuerBlock, rest := pem.Decode(issuerPEM)
		if issuerBlock == nil || issuerBlock.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
			return nil, nil, nil, fmt.Errorf("enrollmentCAFile must contain exactly one PEM certificate")
		}
		caCert, err = x509.ParseCertificate(issuerBlock.Bytes)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse enrollment CA certificate: %w", err)
		}
		trusted := false
		for _, trustedCA := range trustedCAs {
			if bytes.Equal(caCert.Raw, trustedCA.Raw) {
				trusted = true
				break
			}
		}
		if !trusted {
			return nil, nil, nil, fmt.Errorf("enrollment CA certificate must also be present in the client CA trust bundle")
		}
		caKeyPath = tlsCfg.EnrollmentCAKeyFile
	} else {
		// Backward-compatible behavior: the first CA certificate in the trust
		// bundle is the issuer and ca.key beside the bundle is its private key.
		caCert = trustedCAs[0]
	}

	if !caCert.IsCA {
		return nil, nil, nil, fmt.Errorf("configured enrollment certificate is not a CA")
	}
	if caCert.KeyUsage != 0 && caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, nil, fmt.Errorf("configured enrollment CA is not permitted to sign certificates")
	}
	now := time.Now()
	if now.Before(caCert.NotBefore) || !now.Before(caCert.NotAfter) {
		return nil, nil, nil, fmt.Errorf("configured enrollment CA certificate is not currently valid")
	}

	if err := secureSnapshotFile(caKeyPath); err != nil {
		return nil, nil, nil, fmt.Errorf("secure enrollment CA private key: %w", err)
	}
	caKeyPEM, err := os.ReadFile(caKeyPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("enrollment CA private key not found at %s", caKeyPath)
		}
		return nil, nil, nil, err
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil || keyBlock.Type != "RSA PRIVATE KEY" || len(strings.TrimSpace(string(mustPEMRest(caKeyPEM)))) != 0 {
		return nil, nil, nil, fmt.Errorf("enrollment CA key must contain exactly one PKCS#1 RSA private key")
	}
	caKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse enrollment CA private key: %w", err)
	}
	caPublicKey, ok := caCert.PublicKey.(*rsa.PublicKey)
	if !ok || caPublicKey.N.Cmp(caKey.N) != 0 || caPublicKey.E != caKey.E {
		return nil, nil, nil, fmt.Errorf("enrollment CA certificate does not match its private key")
	}
	return caKey, caCert, trustPEM, nil
}

func mustPEMRest(data []byte) []byte {
	_, rest := pem.Decode(data)
	return rest
}
// validateEnrollmentCSRPublicKey restricts issued client identities to key
// types and sizes supported by Iket's TLS client-certificate profile.
func validateEnrollmentCSRPublicKey(publicKey any) (x509.KeyUsage, error) {
	switch key := publicKey.(type) {
	case *rsa.PublicKey:
		if key.N == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 || key.E < 3 || key.E%2 == 0 {
			return 0, fmt.Errorf("CSR RSA public key must be 2048-8192 bits with a valid exponent")
		}
		return x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, nil
	case *ecdsa.PublicKey:
		if key.Curve == nil || (key.Curve.Params().Name != elliptic.P256().Params().Name && key.Curve.Params().Name != elliptic.P384().Params().Name) {
			return 0, fmt.Errorf("CSR ECDSA public key must use P-256 or P-384")
		}
		return x509.KeyUsageDigitalSignature, nil
	default:
		return 0, fmt.Errorf("unsupported CSR public key type %T; use RSA or ECDSA", publicKey)
	}
}

func signEnrollmentCSR(csrPEM []byte, commonName string, caKey *rsa.PrivateKey, caCert *x509.Certificate) ([]byte, *x509.Certificate, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, nil, fmt.Errorf("invalid csr_pem")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, err
	}
	if caKey == nil || caCert == nil {
		return nil, nil, fmt.Errorf("enrollment CA is not available")
	}
	if strings.TrimSpace(commonName) == "" || len(commonName) > 64 {
		return nil, nil, fmt.Errorf("enrollment common name must contain 1-64 characters")
	}
	keyUsage, err := validateEnrollmentCSRPublicKey(csr.PublicKey)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now().UTC()
	notBefore := now.Add(-enrollmentClockSkew)
	if notBefore.Before(caCert.NotBefore) {
		notBefore = caCert.NotBefore
	}
	notAfter := now.Add(enrollmentCertificateLifetime)
	if notAfter.After(caCert.NotAfter) {
		notAfter = caCert.NotAfter
	}
	if !notAfter.After(notBefore) {
		return nil, nil, fmt.Errorf("enrollment CA has insufficient remaining validity")
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	// Deliberately construct the subject and extensions on the server. CSR
	// subject/SAN and requested extensions are not copied into the certificate.
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Iket"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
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
