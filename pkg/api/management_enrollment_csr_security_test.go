package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func enrollmentTestCA(t *testing.T, notAfter time.Time) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Iket test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func enrollmentCSRPEM(t *testing.T, privateKey any, subject pkix.Name, dnsNames ...string) []byte {
	t.Helper()
	template := &x509.CertificateRequest{Subject: subject, DNSNames: dnsNames}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestSignEnrollmentCSRUsesServerControlledIdentityAndProfile(t *testing.T) {
	caKey, caCert := enrollmentTestCA(t, time.Now().Add(2*365*24*time.Hour))
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csr := enrollmentCSRPEM(t, clientKey, pkix.Name{
		CommonName:   "attacker-controlled-cn",
		Organization: []string{"Untrusted Org"},
	}, "attacker.example.com")

	certPEM, cert, err := signEnrollmentCSR(csr, "edge-gateway-01", caKey, caCert)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("signEnrollmentCSR did not return a certificate PEM")
	}
	if cert.Subject.CommonName != "edge-gateway-01" {
		t.Fatalf("certificate CN = %q, want server-controlled CN", cert.Subject.CommonName)
	}
	if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != "Iket" {
		t.Fatalf("certificate organization = %v, want [Iket]", cert.Subject.Organization)
	}
	if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 || len(cert.URIs) != 0 {
		t.Fatalf("CSR SANs were copied into issued certificate: DNS=%v IP=%v URI=%v", cert.DNSNames, cert.IPAddresses, cert.URIs)
	}
	if cert.IsCA || !cert.BasicConstraintsValid {
		t.Fatalf("issued certificate has invalid CA constraints: IsCA=%v BasicConstraintsValid=%v", cert.IsCA, cert.BasicConstraintsValid)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("extended key usage = %v, want clientAuth only", cert.ExtKeyUsage)
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Fatalf("RSA key usage = %v, want digitalSignature + keyEncipherment", cert.KeyUsage)
	}
}

func TestSignEnrollmentCSRBoundsValidityToCAExpiry(t *testing.T) {
	caExpiry := time.Now().UTC().Add(2 * time.Hour)
	caKey, caCert := enrollmentTestCA(t, caExpiry)
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, cert, err := signEnrollmentCSR(enrollmentCSRPEM(t, clientKey, pkix.Name{}), "edge-gateway-01", caKey, caCert)
	if err != nil {
		t.Fatal(err)
	}
	if cert.NotAfter.After(caCert.NotAfter) {
		t.Fatalf("issued certificate expires %s after CA expiry %s", cert.NotAfter, caCert.NotAfter)
	}
	if cert.NotAfter.Sub(time.Now()) > 2*time.Hour {
		t.Fatalf("issued certificate validity exceeds CA remaining lifetime: %s", cert.NotAfter)
	}
}

func TestSignEnrollmentCSRRejectsWeakRSAKey(t *testing.T) {
	caKey, caCert := enrollmentTestCA(t, time.Now().Add(365*24*time.Hour))
	clientKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = signEnrollmentCSR(enrollmentCSRPEM(t, clientKey, pkix.Name{}), "edge-gateway-01", caKey, caCert)
	if err == nil {
		t.Fatal("expected weak RSA CSR key to be rejected")
	}
}

func TestSignEnrollmentCSRAllowsP256WithSignatureOnlyUsage(t *testing.T) {
	caKey, caCert := enrollmentTestCA(t, time.Now().Add(365*24*time.Hour))
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, cert, err := signEnrollmentCSR(enrollmentCSRPEM(t, clientKey, pkix.Name{}), "edge-gateway-01", caKey, caCert)
	if err != nil {
		t.Fatal(err)
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("ECDSA key usage = %v, want digitalSignature only", cert.KeyUsage)
	}
}

func TestSignEnrollmentCSRRejectsUnsupportedECDSACurve(t *testing.T) {
	caKey, caCert := enrollmentTestCA(t, time.Now().Add(365*24*time.Hour))
	clientKey, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = signEnrollmentCSR(enrollmentCSRPEM(t, clientKey, pkix.Name{}), "edge-gateway-01", caKey, caCert)
	if err == nil {
		t.Fatal("expected unsupported ECDSA curve to be rejected")
	}
}
