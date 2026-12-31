package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/bhangun/iket/pkg/config"
)

var managementCORSMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete,
}

var managementCORSHeaders = []string{"Content-Type", "Authorization"}
var enrollmentCORSMethods = []string{http.MethodPost}
var enrollmentCORSHeaders = []string{"Content-Type"}

func (api *ManagementAPI) managementCORSMiddleware(next http.Handler) http.Handler {
	return api.configuredCORSMiddleware(next, false)
}

func (api *ManagementAPI) enrollmentCORSMiddleware(next http.Handler) http.Handler {
	return api.configuredCORSMiddleware(next, true)
}

func (api *ManagementAPI) configuredCORSMiddleware(next http.Handler, enrollment bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}

		api.mu.RLock()
		var policy *config.CORSConfig
		if api.security != nil {
			if enrollment {
				policy = cloneCORSConfig(api.security.EnrollmentCORS)
			} else {
				policy = cloneCORSConfig(api.security.ManagementCORS)
			}
		}
		api.mu.RUnlock()

		preflight := r.Method == http.MethodOptions && strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")) != ""
		if policy == nil || !managementCORSOriginAllowed(policy, origin) {
			if preflight {
				http.Error(w, "CORS origin is not allowed", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		methods, headers := managementCORSAllowedMethods(policy, enrollment), managementCORSAllowedHeaders(policy, enrollment)
		if preflight {
			requestedMethod := strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")))
			if !containsFold(methods, requestedMethod) {
				http.Error(w, "CORS method is not allowed", http.StatusMethodNotAllowed)
				return
			}
			requestedHeaders := splitCORSHeaderList(r.Header.Get("Access-Control-Request-Headers"))
			for _, requested := range requestedHeaders {
				if !containsFold(headers, requested) {
					http.Error(w, "CORS request header is not allowed", http.StatusForbidden)
					return
				}
			}
			setCORSResponseHeaders(w.Header(), policy, origin, methods, headers)
			addCORSVary(w.Header(), "Access-Control-Request-Method")
			addCORSVary(w.Header(), "Access-Control-Request-Headers")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		setCORSResponseHeaders(w.Header(), policy, origin, methods, headers)
		next.ServeHTTP(w, r)
	})
}

func managementCORSOriginAllowed(policy *config.CORSConfig, origin string) bool {
	if policy == nil {
		return false
	}
	for _, allowed := range policy.AllowedOrigins {
		allowed = strings.TrimSpace(allowed)
		if allowed != "" && allowed != "*" && strings.EqualFold(allowed, origin) {
			return true
		}
	}
	return false
}

func managementCORSAllowedMethods(policy *config.CORSConfig, enrollment bool) []string {
	defaults := managementCORSMethods
	if enrollment {
		defaults = enrollmentCORSMethods
	}
	if policy == nil || len(policy.AllowedMethods) == 0 {
		return append([]string(nil), defaults...)
	}
	var allowed []string
	for _, candidate := range policy.AllowedMethods {
		candidate = strings.ToUpper(strings.TrimSpace(candidate))
		if containsFold(defaults, candidate) && !containsFold(allowed, candidate) {
			allowed = append(allowed, candidate)
		}
	}
	return allowed
}

func managementCORSAllowedHeaders(policy *config.CORSConfig, enrollment bool) []string {
	defaults := managementCORSHeaders
	if enrollment {
		defaults = enrollmentCORSHeaders
	}
	if policy == nil || len(policy.AllowedHeaders) == 0 {
		return append([]string(nil), defaults...)
	}
	var allowed []string
	for _, candidate := range policy.AllowedHeaders {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" && candidate != "*" && !containsFold(allowed, candidate) {
			allowed = append(allowed, candidate)
		}
	}
	return allowed
}

func setCORSResponseHeaders(headers http.Header, policy *config.CORSConfig, origin string, methods, allowedHeaders []string) {
	headers.Set("Access-Control-Allow-Origin", origin)
	addCORSVary(headers, "Origin")
	if policy.AllowCredentials {
		headers.Set("Access-Control-Allow-Credentials", "true")
	}
	if len(policy.ExposedHeaders) > 0 {
		headers.Set("Access-Control-Expose-Headers", strings.Join(policy.ExposedHeaders, ", "))
	}
	if len(methods) > 0 {
		headers.Set("Access-Control-Allow-Methods", strings.Join(methods, ", "))
	}
	if len(allowedHeaders) > 0 {
		headers.Set("Access-Control-Allow-Headers", strings.Join(allowedHeaders, ", "))
	}
	if policy.MaxAge > 0 {
		headers.Set("Access-Control-Max-Age", strconv.Itoa(policy.MaxAge))
	}
}

func splitCORSHeaderList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			result = append(result, part)
		}
	}
	return result
}

func containsFold(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

func addCORSVary(headers http.Header, value string) {
	for _, existing := range headers.Values("Vary") {
		for _, token := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(token), value) {
				return
			}
		}
	}
	headers.Add("Vary", value)
}
