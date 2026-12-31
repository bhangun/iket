package config

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
)

func ResolveTLSMaterial(filePath, ref string) ([]byte, error) {
	if resolvedRef := strings.TrimSpace(ref); resolvedRef != "" {
		value, err := ResolveSecretRef(resolvedRef)
		if err != nil {
			return nil, err
		}
		return []byte(value), nil
	}

	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		return nil, nil
	}
	return os.ReadFile(filePath)
}

func LoadTLSCertificateFromConfig(tlsCfg TLSConfig) (tls.Certificate, error) {
	certPEM, err := ResolveTLSMaterial(tlsCfg.CertFile, tlsCfg.CertRef)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := ResolveTLSMaterial(tlsCfg.KeyFile, tlsCfg.KeyRef)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return tls.Certificate{}, fmt.Errorf("tls certificate and private key are required")
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func LoadClientCAPoolFromConfig(tlsCfg TLSConfig) (*x509.CertPool, error) {
	caPEM, err := ResolveTLSMaterial(tlsCfg.ClientCAFile, tlsCfg.ClientCARef)
	if err != nil {
		return nil, err
	}
	if len(caPEM) == 0 {
		return nil, nil
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("failed to append client CA certificate to pool")
	}
	return caPool, nil
}

func BuildRuntimeTLSConfig(tlsCfg TLSConfig) (*tls.Config, error) {
	serverTLSConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	switch tlsCfg.MinVersion {
	case "TLS1.0":
		serverTLSConfig.MinVersion = tls.VersionTLS10
	case "TLS1.1":
		serverTLSConfig.MinVersion = tls.VersionTLS11
	case "TLS1.2":
		serverTLSConfig.MinVersion = tls.VersionTLS12
	case "TLS1.3":
		serverTLSConfig.MinVersion = tls.VersionTLS13
	}

	cert, err := LoadTLSCertificateFromConfig(tlsCfg)
	if err != nil {
		return nil, err
	}
	serverTLSConfig.Certificates = []tls.Certificate{cert}

	if strings.TrimSpace(tlsCfg.ClientCAFile) != "" || strings.TrimSpace(tlsCfg.ClientCARef) != "" {
		caPool, err := LoadClientCAPoolFromConfig(tlsCfg)
		if err != nil {
			return nil, err
		}
		serverTLSConfig.ClientCAs = caPool
		switch tlsCfg.ClientAuthType {
		case "RequestClientCert":
			serverTLSConfig.ClientAuth = tls.RequestClientCert
		case "RequireAnyClientCert":
			serverTLSConfig.ClientAuth = tls.RequireAnyClientCert
		case "VerifyClientCertIfGiven":
			serverTLSConfig.ClientAuth = tls.VerifyClientCertIfGiven
		case "RequireAndVerifyClientCert":
			serverTLSConfig.ClientAuth = tls.RequireAndVerifyClientCert
		default:
			serverTLSConfig.ClientAuth = tls.NoClientCert
		}
	}

	return serverTLSConfig, nil
}
