package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"
)

const certificateExpiryWarningWindow = 30 * 24 * time.Hour

type certificateHealth struct {
	Name      string
	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
	DaysLeft  int
	Status    string
}

func inspectContextCertificates(ctx Context, now time.Time) ([]certificateHealth, error) {
	if strings.TrimSpace(ctx.CAFile) == "" || strings.TrimSpace(ctx.CertFile) == "" || strings.TrimSpace(ctx.KeyFile) == "" {
		return nil, fmt.Errorf("context must configure CA, client certificate, and client key files")
	}

	ca, err := readCertificateFile(ctx.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	clientCert, err := readCertificateFile(ctx.CertFile)
	if err != nil {
		return nil, fmt.Errorf("read client certificate: %w", err)
	}
	if _, err := tls.LoadX509KeyPair(ctx.CertFile, ctx.KeyFile); err != nil {
		return nil, fmt.Errorf("client certificate/private key validation failed: %w", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	_, verifyErr := clientCert.Verify(x509.VerifyOptions{
		Roots: roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: now,
	})

	health := []certificateHealth{
		certificateHealthFor("CA", ca, now),
		certificateHealthFor("Client", clientCert, now),
	}
	if verifyErr != nil && (health[1].Status == "healthy" || health[1].Status == "expiring") {
		health[1].Status = "untrusted"
	}
	return health, nil
}

func readCertificateFile(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no CERTIFICATE PEM block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return cert, nil
}

func certificateHealthFor(name string, cert *x509.Certificate, now time.Time) certificateHealth {
	days := int(cert.NotAfter.Sub(now).Hours() / 24)
	status := "healthy"
	switch {
	case now.Before(cert.NotBefore):
		status = "not-yet-valid"
	case !now.Before(cert.NotAfter):
		status = "expired"
	case cert.NotAfter.Sub(now) <= certificateExpiryWarningWindow:
		status = "expiring"
	}
	return certificateHealth{
		Name: name, Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
		NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, DaysLeft: days, Status: status,
	}
}

func certificateHealthHasCriticalIssue(items []certificateHealth) bool {
	for _, item := range items {
		switch item.Status {
		case "expired", "not-yet-valid", "untrusted":
			return true
		}
	}
	return false
}
