package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"\n\t"github.com/bhangun/iket/pkg/core/clientip"
)

type ctxKey string

const clientIPKey ctxKey = "clientIP"
const matchedRouteKey ctxKey = "matchedRoute"
const routeVarsKey ctxKey = "routeVars"
const tenantRealmKey ctxKey = "tenantRealm"
const requestIDKey ctxKey = "requestID"
const graphQLOperationKey ctxKey = "graphqlOperationName"
const policyHitHeader = "X-Iket-Policy-Hit"

type matchedRouteContext struct {
	Route config.RouterConfig
	Vars  map[string]string
}

// getIP returns the address of the direct TCP peer and never consults headers.
func getIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	remoteAddr := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	if ip := net.ParseIP(remoteAddr); ip != nil {
		return ip.String()
	}
	return remoteAddr
}

// resolveClientIP delegates to the shared trusted-proxy resolver.
func resolveClientIP(r *http.Request, trusted []*net.IPNet) string {
	if r == nil {
		return ""
	}
	return clientip.Resolve(r.RemoteAddr, r.Header.Values("X-Forwarded-For"), trusted)
}

