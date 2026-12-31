package api

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/gorilla/mux"
	"go.uber.org/zap"
)

const (
	managementRoleViewer   = "viewer"
	managementRoleOperator = "operator"
	managementRoleAdmin    = "admin"
)

// SetSecurityConfig installs the operator authentication and authorization
// policy used by every management REST, SSE, and WebSocket endpoint.
func (api *ManagementAPI) SetSecurityConfig(security config.SecurityConfig) {
	security.BasicAuthUsers = cloneBasicAuthUsers(security.BasicAuthUsers)
	security.BasicAuthRoles = cloneBasicAuthRoles(security.BasicAuthRoles)
	security.ManagementCORS = cloneCORSConfig(security.ManagementCORS)
	security.EnrollmentCORS = cloneCORSConfig(security.EnrollmentCORS)
	api.mu.Lock()
	defer api.mu.Unlock()
	api.security = &security
}

func cloneBasicAuthUsers(users map[string]string) map[string]string {
	if len(users) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(users))
	for username, password := range users {
		cloned[username] = password
	}
	return cloned
}

func cloneCORSConfig(cors *config.CORSConfig) *config.CORSConfig {
	if cors == nil {
		return nil
	}
	cloned := *cors
	cloned.AllowedOrigins = append([]string(nil), cors.AllowedOrigins...)
	cloned.AllowedMethods = append([]string(nil), cors.AllowedMethods...)
	cloned.AllowedHeaders = append([]string(nil), cors.AllowedHeaders...)
	cloned.ExposedHeaders = append([]string(nil), cors.ExposedHeaders...)
	return &cloned
}

func cloneBasicAuthRoles(roles map[string]string) map[string]string {
	if len(roles) == 0 {
		return nil
	}
	cloned := make(map[string]string, len(roles))
	for username, role := range roles {
		cloned[username] = strings.ToLower(strings.TrimSpace(role))
	}
	return cloned
}

func hasConfiguredBasicAuthUser(users map[string]string) bool {
	for username, password := range users {
		if username != "" && password != "" {
			return true
		}
	}
	return false
}

// managementPolicyKey identifies a concrete registered management endpoint.
func managementPolicyKey(method, pathTemplate string) string {
	return method + " " + pathTemplate
}

// buildManagementPolicyRegistry derives an immutable policy entry only for
// routes with an explicit built-in declaration or extension route name. Any
// undeclared endpoint is omitted and denied by the middleware.
func buildManagementPolicyRegistry(router *mux.Router) map[string]string {
	policies := make(map[string]string)
	_ = router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		pathTemplate, err := route.GetPathTemplate()
		if err != nil || !strings.HasPrefix(pathTemplate, "/api/v1/") {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			return nil
		}
		permission, declared := "", false
		if len(methods) > 0 {
			permission, declared = managementEndpointPermissions[managementPolicyKey(methods[0], pathTemplate)]
		}
		if !declared {
			name := route.GetName()
			if strings.HasPrefix(name, "iket.permission:") {
				permission = strings.TrimPrefix(name, "iket.permission:")
				declared = true
			}
		}
		if declared {
			for _, method := range methods {
				policies[managementPolicyKey(method, pathTemplate)] = permission
			}
		}
		return nil
	})
	return policies
}

func managementRoleAllows(role, required string) bool {
	switch role {
	case managementRoleAdmin:
		return true
	case managementRoleOperator:
		return required == managementRoleViewer || required == managementRoleOperator
	case managementRoleViewer:
		return required == managementRoleViewer
	default:
		return false
	}
}

func (api *ManagementAPI) managementSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.mu.RLock()
		var security *config.SecurityConfig
		if api.security != nil {
			copy := *api.security
			copy.BasicAuthUsers = cloneBasicAuthUsers(api.security.BasicAuthUsers)
			copy.BasicAuthRoles = cloneBasicAuthRoles(api.security.BasicAuthRoles)
			security = &copy
		}
		api.mu.RUnlock()

		if security == nil || !security.EnableBasicAuth || !hasConfiguredBasicAuthUser(security.BasicAuthUsers) {
			http.Error(w, "management authentication is not configured", http.StatusServiceUnavailable)
			return
		}
		// Management traffic must never send reusable Basic Auth credentials over
		// plaintext HTTP. VerifiedChains is populated only after successful client
		// certificate verification by the TLS server.
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "mutual TLS client certificate required", http.StatusForbidden)
			return
		}
		username, password, ok := r.BasicAuth()
		expected, exists := security.BasicAuthUsers[username]
		if !ok || !exists || subtle.ConstantTimeCompare([]byte(password), []byte(expected)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Iket Management", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		// The router supplies its matched path template in production. The
		// literal-path fallback keeps the middleware independently testable;
		// authorization still requires an exact method + path registry entry.
		pathTemplate := r.URL.Path
		if route := mux.CurrentRoute(r); route != nil {
			var err error
			pathTemplate, err = route.GetPathTemplate()
			if err != nil {
				http.Error(w, "management route policy is unavailable", http.StatusForbidden)
				return
			}
		}
		api.mu.RLock()
		requiredPermission, policyRegistered := api.managementPolicies[managementPolicyKey(r.Method, pathTemplate)]
		api.mu.RUnlock()
		if !policyRegistered || requiredPermission == "" {
			http.Error(w, "management route is not authorized", http.StatusForbidden)
			return
		}
		role, roleAssigned := security.BasicAuthRoles[username]
		if len(security.BasicAuthRoles) == 0 {
			// Backward compatibility: installations that have not enabled
			// role assignments retain the historical authenticated-admin behavior.
			role = managementRoleAdmin
		} else if !roleAssigned || role == "" {
			// Once RBAC is configured, an omitted or empty assignment must not
			// silently grant administrator privileges.
			role = ""
		}
		if !managementPermissionAllows(role, requiredPermission) {
			if api.logger != nil {
				api.logger.Warn("Management authorization denied",
					zap.String("username", username),
					zap.String("role", role),
					zap.String("method", r.Method),
					zap.String("path", r.URL.Path),
					zap.String("required_permission", requiredPermission),
				)
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && api.logger != nil {
			api.logger.Info("Management mutation authorized",
				zap.String("username", username),
				zap.String("role", role),
				zap.String("method", r.Method),
				zap.String("path", r.URL.Path),
			)
		}
		// Install the verified Basic Auth principal only after both mTLS and
		// credential checks have succeeded. Never trust a caller-supplied actor header.
		r = r.WithContext(context.WithValue(r.Context(), managementActorContextKey{}, username))
		next.ServeHTTP(w, r)
	})
}
