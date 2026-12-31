package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

func TestParseEnrollmentTokenRequiresSafeSingleDotFormat(t *testing.T) {
	tests := []struct {
		name       string
		token      string
		wantID     string
		wantSecret string
		wantErr    bool
	}{
		{
			name:       "valid",
			token:      "tok-1.SECRET_2",
			wantID:     "tok-1",
			wantSecret: "SECRET_2",
		},
		{
			name:       "trims outer whitespace",
			token:      " \ntok.secret\t ",
			wantID:     "tok",
			wantSecret: "secret",
		},
		{
			name:    "missing separator",
			token:   "tok-secret",
			wantErr: true,
		},
		{
			name:    "empty id",
			token:   ".secret",
			wantErr: true,
		},
		{
			name:    "empty secret",
			token:   "tok.",
			wantID:  "tok",
			wantErr: true,
		},
		{
			name:    "extra separator",
			token:   "tok.secret.extra",
			wantID:  "tok",
			wantErr: true,
		},
		{
			name:    "space before secret",
			token:   "tok. secret",
			wantID:  "tok",
			wantErr: true,
		},
		{
			name:    "space inside secret",
			token:   "tok.sec ret",
			wantID:  "tok",
			wantErr: true,
		},
		{
			name:    "path separator in id",
			token:   "tok/secret.secret",
			wantErr: true,
		},
		{
			name:    "punctuation in secret",
			token:   "tok.secret!",
			wantID:  "tok",
			wantErr: true,
		},
		{
			name:    "oversized id",
			token:   strings.Repeat("a", maxEnrollmentTokenComponentLength+1) + ".secret",
			wantErr: true,
		},
		{
			name:    "oversized secret",
			token:   "tok." + strings.Repeat("a", maxEnrollmentTokenComponentLength+1),
			wantID:  "tok",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotID, gotSecret, err := parseEnrollmentToken(tt.token)
			if tt.wantErr {
				if !coreerrors.IsCode(err, coreerrors.CodeEnrollmentTokenInvalid) {
					t.Fatalf("expected invalid enrollment token error, got id=%q secret=%q err=%v", gotID, gotSecret, err)
				}
				if gotID != tt.wantID {
					t.Fatalf("expected invalid token audit id %q, got %q", tt.wantID, gotID)
				}
				if gotSecret != "" {
					t.Fatalf("expected invalid token secret to be blank, got %q", gotSecret)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseEnrollmentToken returned error: %v", err)
			}
			if gotID != tt.wantID || gotSecret != tt.wantSecret {
				t.Fatalf("expected id=%q secret=%q, got id=%q secret=%q", tt.wantID, tt.wantSecret, gotID, gotSecret)
			}
		})
	}
}

func TestLoadEnrollmentCAAcceptsValidMaterial(t *testing.T) {
	caFile, wantCert, wantKey := writeLoadEnrollmentCATestMaterial(t, loadEnrollmentCATestOptions{})

	gotKey, gotCert, gotPEM, err := loadEnrollmentCA(config.TLSConfig{ClientCAFile: caFile})
	if err != nil {
		t.Fatalf("loadEnrollmentCA returned error: %v", err)
	}
	if gotCert.SerialNumber.Cmp(wantCert.SerialNumber) != 0 {
		t.Fatalf("expected CA serial %s, got %s", wantCert.SerialNumber, gotCert.SerialNumber)
	}
	if gotKey.PublicKey.N.Cmp(wantKey.PublicKey.N) != 0 || gotKey.PublicKey.E != wantKey.PublicKey.E {
		t.Fatalf("expected loaded private key to match written CA key")
	}
	if len(gotPEM) == 0 {
		t.Fatalf("expected returned CA PEM bytes")
	}
}

func TestLoadEnrollmentCARejectsUnsafeMaterial(t *testing.T) {
	now := time.Now().UTC()
	tests := []struct {
		name string
		opts loadEnrollmentCATestOptions
		want string
	}{
		{
			name: "extra certificate block",
			opts: loadEnrollmentCATestOptions{AppendExtraCertBlock: true},
			want: "exactly one certificate",
		},
		{
			name: "not a CA",
			opts: loadEnrollmentCATestOptions{IsCA: boolPtr(false)},
			want: "must be a CA certificate",
		},
		{
			name: "missing certificate signing usage",
			opts: loadEnrollmentCATestOptions{KeyUsage: x509.KeyUsageDigitalSignature},
			want: "allowed to sign certificates",
		},
		{
			name: "expired",
			opts: loadEnrollmentCATestOptions{NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)},
			want: "expired",
		},
		{
			name: "not yet valid",
			opts: loadEnrollmentCATestOptions{NotBefore: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour)},
			want: "not valid yet",
		},
		{
			name: "mismatched private key",
			opts: loadEnrollmentCATestOptions{WriteMismatchedKey: true},
			want: "does not match",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			caFile, _, _ := writeLoadEnrollmentCATestMaterial(t, tt.opts)

			_, _, _, err := loadEnrollmentCA(config.TLSConfig{ClientCAFile: caFile})
			if err == nil {
				t.Fatalf("expected loadEnrollmentCA to reject %s", tt.name)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error to contain %q, got %v", tt.want, err)
			}
		})
	}
}

func TestEnrollmentSecretHashMatches(t *testing.T) {
	hash := hashEnrollmentSecret("secret")
	tests := []struct {
		name         string
		expectedHash string
		secret       string
		want         bool
	}{
		{
			name:         "matches",
			expectedHash: hash,
			secret:       "secret",
			want:         true,
		},
		{
			name:         "matches uppercase with whitespace",
			expectedHash: " \n" + strings.ToUpper(hash) + "\t ",
			secret:       "secret",
			want:         true,
		},
		{
			name:         "wrong secret",
			expectedHash: hash,
			secret:       "wrong",
			want:         false,
		},
		{
			name:         "malformed hash",
			expectedHash: "not-hex",
			secret:       "secret",
			want:         false,
		},
		{
			name:         "wrong hash length",
			expectedHash: "abcd",
			secret:       "secret",
			want:         false,
		},
		{
			name:         "empty hash",
			expectedHash: "",
			secret:       "secret",
			want:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := enrollmentSecretHashMatches(tt.expectedHash, tt.secret); got != tt.want {
				t.Fatalf("expected %v, got %v", tt.want, got)
			}
		})
	}
}

func TestSignEnrollmentCSRAcceptsSingleCertificateRequest(t *testing.T) {
	caFile, _, _ := writeLoadEnrollmentCATestMaterial(t, loadEnrollmentCATestOptions{})
	caKey, caCert, _, err := loadEnrollmentCA(config.TLSConfig{ClientCAFile: caFile})
	if err != nil {
		t.Fatalf("loadEnrollmentCA returned error: %v", err)
	}

	certPEM, cert, err := signEnrollmentCSR(enrollmentCryptoTestCSR(t), "laptop", caKey, caCert)
	if err != nil {
		t.Fatalf("signEnrollmentCSR returned error: %v", err)
	}
	if len(certPEM) == 0 {
		t.Fatalf("expected signed certificate PEM")
	}
	if cert.Subject.CommonName != "laptop" {
		t.Fatalf("expected signed cert common name laptop, got %q", cert.Subject.CommonName)
	}
	if !enrollmentIdentityHasExtKeyUsage(cert, x509.ExtKeyUsageClientAuth) {
		t.Fatalf("expected signed cert to include clientAuth EKU, got %v", cert.ExtKeyUsage)
	}
}

func TestSignEnrollmentCSRRejectsUnsafeCSRPEM(t *testing.T) {
	caFile, _, _ := writeLoadEnrollmentCATestMaterial(t, loadEnrollmentCATestOptions{})
	caKey, caCert, _, err := loadEnrollmentCA(config.TLSConfig{ClientCAFile: caFile})
	if err != nil {
		t.Fatalf("loadEnrollmentCA returned error: %v", err)
	}
	validCSR := enrollmentCryptoTestCSR(t)
	tests := []struct {
		name   string
		csrPEM []byte
		want   string
	}{
		{
			name:   "not PEM",
			csrPEM: []byte("not-a-csr"),
			want:   "invalid csr_pem",
		},
		{
			name:   "wrong PEM type",
			csrPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not-a-csr")}),
			want:   "CERTIFICATE REQUEST",
		},
		{
			name:   "extra PEM block",
			csrPEM: append(append([]byte{}, validCSR...), validCSR...),
			want:   "exactly one certificate request",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := signEnrollmentCSR(tt.csrPEM, "laptop", caKey, caCert)
			if err == nil {
				t.Fatalf("expected signEnrollmentCSR to reject %s", tt.name)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error to contain %q, got %v", tt.want, err)
			}
		})
	}
}

type loadEnrollmentCATestOptions struct {
	AppendExtraCertBlock bool
	BasicConstraintsSet  *bool
	IsCA                 *bool
	KeyUsage             x509.KeyUsage
	NotBefore            time.Time
	NotAfter             time.Time
	WriteMismatchedKey   bool
}

func writeLoadEnrollmentCATestMaterial(t *testing.T, opts loadEnrollmentCATestOptions) (string, *x509.Certificate, *rsa.PrivateKey) {
	t.Helper()

	certKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	fileKey := certKey
	if opts.WriteMismatchedKey {
		fileKey, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate mismatched CA key: %v", err)
		}
	}

	notBefore := opts.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now().Add(-time.Hour)
	}
	notAfter := opts.NotAfter
	if notAfter.IsZero() {
		notAfter = time.Now().Add(time.Hour)
	}
	keyUsage := opts.KeyUsage
	if keyUsage == 0 {
		keyUsage = x509.KeyUsageCertSign
	}
	isCA := true
	if opts.IsCA != nil {
		isCA = *opts.IsCA
	}
	basicConstraintsValid := true
	if opts.BasicConstraintsSet != nil {
		basicConstraintsValid = *opts.BasicConstraintsSet
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "iket-enrollment-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		IsCA:                  isCA,
		BasicConstraintsValid: basicConstraintsValid,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &certKey.PublicKey, certKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse generated CA certificate: %v", err)
	}

	dir := t.TempDir()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if opts.AppendExtraCertBlock {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	caFile := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, certPEM, 0600); err != nil {
		t.Fatalf("write CA certificate: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(dir, "ca.key"),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(fileKey)}),
		0600,
	); err != nil {
		t.Fatalf("write CA key: %v", err)
	}
	return caFile, cert, fileKey
}

func boolPtr(value bool) *bool {
	return &value
}

func enrollmentCryptoTestCSR(t *testing.T) []byte {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate CSR key: %v", err)
	}
	csr, err := x509.CreateCertificateRequest(
		rand.Reader,
		&x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName: "laptop",
			},
		},
		key,
	)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})
}
