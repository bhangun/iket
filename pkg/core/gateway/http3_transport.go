package gateway

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"

	"github.com/quic-go/quic-go/http3"

	"github.com/bhangun/iket/pkg/config"
)

type http3Transport interface {
	ListenAndServe() error
	Shutdown(context.Context) error
	SetQUICHeaders(http.Header) error
}

func buildServerTLSConfig(tlsCfg config.TLSConfig) (*tls.Config, error) {
	if tlsCfg.ClientCRLFile != "" && tlsCfg.ClientCAFile == "" {
		return nil, fmt.Errorf("clientCAFile is required when clientCRLFile is configured")
	}
	var serverTLSConfig *tls.Config
	var err error
	if tlsCfg.CertFile != "" || tlsCfg.CertRef != "" || tlsCfg.KeyFile != "" || tlsCfg.KeyRef != "" {
		serverTLSConfig, err = config.BuildRuntimeTLSConfig(tlsCfg)
		if err != nil {
			return nil, err
		}
	} else {
		serverTLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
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
		if tlsCfg.ClientCAFile != "" || tlsCfg.ClientCARef != "" {
			caPool, poolErr := config.LoadClientCAPoolFromConfig(tlsCfg)
			if poolErr != nil {
				return nil, poolErr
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
	}
	if tlsCfg.ClientCRLFile != "" && serverTLSConfig.ClientAuth != tls.RequireAndVerifyClientCert && serverTLSConfig.ClientAuth != tls.VerifyClientCertIfGiven {
		return nil, fmt.Errorf("client CRL enforcement requires RequireAndVerifyClientCert or VerifyClientCertIfGiven")
	}
	if tlsCfg.ClientCRLFile != "" {
		revokedSerials, err := loadClientRevocationList(tlsCfg.ClientCRLFile, tlsCfg.ClientCAFile)
		if err != nil {
			return nil, err
		}
		serverTLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return nil
			}
			if len(state.VerifiedChains) == 0 {
				return fmt.Errorf("client certificate was not verified; cannot enforce revocation")
			}
			serial := state.PeerCertificates[0].SerialNumber.Text(16)
			if _, revoked := revokedSerials[serial]; revoked {
				return fmt.Errorf("client certificate is revoked")
			}
			return nil
		}
	}
	return serverTLSConfig, nil
}

func buildHTTP3Transport(tlsCfg config.TLSConfig, handler http.Handler) (http3Transport, error) {
	if !tlsCfg.HTTP3Enabled { return nil, nil }
	tlsPort := tlsCfg.EffectivePort(0)
	http3Port := tlsCfg.EffectiveHTTP3Port(tlsPort)
	serverTLSConfig, err := buildServerTLSConfig(tlsCfg)
	if err != nil { return nil, err }
	quicTLSConfig := http3.ConfigureTLSConfig(serverTLSConfig)
	if quicTLSConfig.MinVersion < tls.VersionTLS13 {
		quicTLSConfig.MinVersion = tls.VersionTLS13
	}
	if len(quicTLSConfig.Certificates) == 0 {
		cert, err := tls.LoadX509KeyPair(tlsCfg.CertFile, tlsCfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load HTTP/3 certificate pair: %w", err)
		}
		quicTLSConfig.Certificates = []tls.Certificate{cert}
	}

	return &http3.Server{
		Addr:            fmt.Sprintf(":%d", http3Port),
		Port:            http3Port,
		Handler:         handler,
		TLSConfig:       quicTLSConfig,
		EnableDatagrams: tlsCfg.HTTP3Datagrams,
	}, nil
}

func wrapHandlerWithHTTP3Advertisement(next http.Handler, transport http3Transport) http.Handler {
	if next == nil || transport == nil { return next }
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r != nil && r.TLS != nil { _ = transport.SetQUICHeaders(w.Header()) }
		next.ServeHTTP(w, r)
	})
}
