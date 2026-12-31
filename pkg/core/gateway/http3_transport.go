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
	return config.BuildRuntimeTLSConfig(tlsCfg)
}

func buildHTTP3Transport(tlsCfg config.TLSConfig, handler http.Handler) (http3Transport, error) {
	if !tlsCfg.HTTP3Enabled {
		return nil, nil
	}

	tlsPort := tlsCfg.EffectivePort(0)
	http3Port := tlsCfg.EffectiveHTTP3Port(tlsPort)
	serverTLSConfig, err := buildServerTLSConfig(tlsCfg)
	if err != nil {
		return nil, err
	}
	quicTLSConfig := http3.ConfigureTLSConfig(serverTLSConfig)
	if quicTLSConfig.MinVersion < tls.VersionTLS13 {
		quicTLSConfig.MinVersion = tls.VersionTLS13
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
	if next == nil || transport == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r != nil && r.TLS != nil {
			_ = transport.SetQUICHeaders(w.Header())
		}
		next.ServeHTTP(w, r)
	})
}
