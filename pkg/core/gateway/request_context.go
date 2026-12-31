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

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/clientip"
)

type ctxKey string

const clientIPKey ctxKey = "clientIP"
const geoIPKey ctxKey = "geoIP"
const matchedRouteKey ctxKey = "matchedRoute"
const routeVarsKey ctxKey = "routeVars"
const tenantRealmKey ctxKey = "tenantRealm"
const requestIDKey ctxKey = "requestID"
const agentActionIDKey ctxKey = "agentActionID"
const graphQLOperationKey ctxKey = "graphqlOperationName"
const policyHitHeader = "X-Iket-Policy-Hit"
const agentActionIDHeader = "X-Agent-Action-Id"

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

func GetClientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey).(string); ok {
		return ip
	}
	return ""
}

func GetGeoIP(r *http.Request) (GeoIPInfo, bool) {
	if r == nil {
		return GeoIPInfo{}, false
	}
	if info, ok := r.Context().Value(geoIPKey).(GeoIPInfo); ok && !info.Empty() {
		return info, true
	}
	return GeoIPInfo{}, false
}

func GetRequestID(r *http.Request) string {
	if requestID, ok := r.Context().Value(requestIDKey).(string); ok {
		return requestID
	}
	return ""
}

func GetAgentActionID(r *http.Request) string {
	if actionID, ok := r.Context().Value(agentActionIDKey).(string); ok {
		return actionID
	}
	return ""
}

func resolvedAgentActionID(r *http.Request) string {
	if r == nil {
		return ""
	}
	if actionID := strings.TrimSpace(GetAgentActionID(r)); actionID != "" {
		return actionID
	}
	return strings.TrimSpace(r.Header.Get(agentActionIDHeader))
}

func setAgentActionIDHeader(headers http.Header, r *http.Request) {
	if headers == nil {
		return
	}
	if actionID := resolvedAgentActionID(r); actionID != "" {
		headers.Set(agentActionIDHeader, actionID)
	}
}

func GetMatchedRoute(r *http.Request) (config.RouterConfig, bool) {
	if matched, ok := r.Context().Value(matchedRouteKey).(matchedRouteContext); ok {
		return matched.Route, true
	}
	return config.RouterConfig{}, false
}

func GetRouteVars(r *http.Request) map[string]string {
	if matched, ok := r.Context().Value(matchedRouteKey).(matchedRouteContext); ok && matched.Vars != nil {
		return matched.Vars
	}
	if vars, ok := r.Context().Value(routeVarsKey).(map[string]string); ok {
		return vars
	}
	return nil
}

func GetTenantRealm(r *http.Request) string {
	if realm, ok := r.Context().Value(tenantRealmKey).(string); ok {
		return realm
	}
	return ""
}

func rolloutBucketKey(r *http.Request) string {
	if r == nil {
		return ""
	}
	if requestID := strings.TrimSpace(r.Header.Get("X-Request-Id")); requestID != "" {
		return requestID
	}
	if clientIP := strings.TrimSpace(GetClientIP(r)); clientIP != "" {
		return clientIP
	}
	return strings.TrimSpace(r.UserAgent()) + "|" + r.URL.Path
}

func ensureRequestID(r *http.Request) string {
	if requestID := r.Header.Get("X-Request-Id"); requestID != "" {
		return requestID
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err == nil {
		requestID := hex.EncodeToString(buf)
		r.Header.Set("X-Request-Id", requestID)
		return requestID
	}
	requestID := fmt.Sprintf("%d", time.Now().UnixNano())
	r.Header.Set("X-Request-Id", requestID)
	return requestID
}

func routeNameForLog(r *http.Request) string {
	if route, ok := GetMatchedRoute(r); ok {
		if route.Name != "" {
			return route.Name
		}
		return route.Path
	}
	return ""
}

func serviceNameForLog(g *Gateway, r *http.Request) string {
	route, ok := GetMatchedRoute(r)
	if !ok {
		return ""
	}
	service := g.config.FindServiceForRoute(route.Path, r.Method, route.MatchHeaders)
	if service == nil {
		return route.ServiceName
	}
	return service.Name
}

func withClientIP(ctx context.Context, clientIP string) context.Context {
	return context.WithValue(ctx, clientIPKey, clientIP)
}

func withGeoIP(ctx context.Context, info GeoIPInfo) context.Context {
	if info.Empty() {
		return ctx
	}
	return context.WithValue(ctx, geoIPKey, info)
}
