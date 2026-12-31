package upstream

import (
	"crypto/tls"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"
)

// proxyTransportStats contains process-local observations from net/http/httptrace.
// It intentionally does not attempt to expose Transport's private pool occupancy.
type proxyTransportStats struct {
	connectionsReused       atomic.Uint64
	connectionsNew          atomic.Uint64
	connectAttempts         atomic.Uint64
	connectSucceeded        atomic.Uint64
	connectFailed           atomic.Uint64
	tlsHandshakes           atomic.Uint64
	tlsHandshakeFailed      atomic.Uint64
	connectionAcquisitions  atomic.Uint64
	connectionAcquireNanos atomic.Uint64
}

func (s *proxyTransportStats) trace() *httptrace.ClientTrace {
	var mu sync.Mutex
	var getConnStarted time.Time

	return &httptrace.ClientTrace{
		GetConn: func(string) {
			mu.Lock()
			getConnStarted = time.Now()
			mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			s.connectionAcquisitions.Add(1)
			if info.Reused {
				s.connectionsReused.Add(1)
			} else {
				s.connectionsNew.Add(1)
			}
			mu.Lock()
			started := getConnStarted
			mu.Unlock()
			if !started.IsZero() {
				s.connectionAcquireNanos.Add(uint64(time.Since(started)))
			}
		},
		ConnectStart: func(_, _ string) {
			s.connectAttempts.Add(1)
		},
		ConnectDone: func(_, _ string, err error) {
			if err != nil {
				s.connectFailed.Add(1)
				return
			}
			s.connectSucceeded.Add(1)
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			s.tlsHandshakes.Add(1)
			if err != nil {
				s.tlsHandshakeFailed.Add(1)
			}
		},
	}
}

func (s *proxyTransportStats) snapshot() map[string]uint64 {
	if s == nil {
		return map[string]uint64{}
	}
	return map[string]uint64{
		"connections_reused_total":                 s.connectionsReused.Load(),
		"connections_new_total":                    s.connectionsNew.Load(),
		"connect_attempts_total":                   s.connectAttempts.Load(),
		"connect_succeeded_total":                  s.connectSucceeded.Load(),
		"connect_failed_total":                     s.connectFailed.Load(),
		"tls_handshakes_total":                     s.tlsHandshakes.Load(),
		"tls_handshake_failed_total":               s.tlsHandshakeFailed.Load(),
		"connection_acquisitions_total":            s.connectionAcquisitions.Load(),
		"connection_acquire_duration_ns_total":      s.connectionAcquireNanos.Load(),
	}
}
