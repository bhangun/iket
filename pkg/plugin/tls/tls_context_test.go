package tls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestTLSPluginSupportsCertAndKeyRefs(t *testing.T) {
	certPEM, keyPEM := testTLSCertificatePair(t)
	t.Setenv("IKET_TEST_TLS_PLUGIN_CERT", string(certPEM))
	t.Setenv("IKET_TEST_TLS_PLUGIN_KEY", string(keyPEM))

	plugin := &TLSPlugin{}
	if err := plugin.Initialize(map[string]interface{}{
		"enabled":  true,
		"cert_ref": "env:IKET_TEST_TLS_PLUGIN_CERT",
		"key_ref":  "env:IKET_TEST_TLS_PLUGIN_KEY",
	}); err != nil {
		t.Fatalf("expected tls plugin to initialize from refs, got %v", err)
	}
	if plugin.GetTLSConfig() == nil {
		t.Fatalf("expected tls config to be built")
	}
}

func testTLSCertificatePair(t *testing.T) ([]byte, []byte) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "localhost",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certPEM, keyPEM
}
