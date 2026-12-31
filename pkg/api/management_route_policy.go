package api

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/gorilla/mux"
)

// managementEndpointPermissions is the explicit authorization contract for
// built-in management endpoints. Every route is declared by HTTP method and
// Gorilla Mux path template; no method-based or prefix-based fallback grants
// access. Add a declaration whenever a built-in endpoint is added.
var managementEndpointPermissions = map[string]string{
	"OPTIONS /api/v1/": "gateway.read",
	"GET /api/v1/gateway/status": "gateway.read",
	"GET /api/v1/gateway/edition": "gateway.read",
	"GET /api/v1/gateway/capabilities": "gateway.read",
	"GET /api/v1/gateway/capabilities/{key}": "gateway.read",
	"GET /api/v1/gateway/extensions": "gateway.read",
	"GET /api/v1/gateway/extensions/{name}": "gateway.read",
	"GET /api/v1/gateway/config": "gateway.config.read",
	"PUT /api/v1/gateway/config": "gateway.config.write",
	"GET /api/v1/gateway/config/self-test": "gateway.config.read",
	"POST /api/v1/gateway/reload": "gateway.operate",
	"GET /api/v1/gateway/metrics": "gateway.read",
	"GET /api/v1/gateway/admission": "gateway.read",
	"GET /api/v1/gateway/telemetry/requests": "gateway.read",
	"GET /api/v1/gateway/telemetry/rate-limits": "gateway.read",
	"GET /api/v1/gateway/telemetry/policies": "gateway.read",
	"GET /api/v1/gateway/telemetry/backends": "gateway.read",
	"GET /api/v1/gateway/backends": "gateway.read",
	"GET /api/v1/gateway/route-policy": "gateway.read",
	"GET /api/v1/gateway/route-policy/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-profile": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-profile/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-profile/explain": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-profile/explain/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-profile/explain/bundle": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-profile/explain/bundle/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-preset": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-preset/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-group-preset": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-group-preset/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-group-preset/explain": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-group-preset/explain/bundle/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-group-preset/explain/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-preset/explain": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-preset/explain/bundle/diff": "gateway.read",
	"GET /api/v1/gateway/limit-class-digest-assertion-preset/explain/diff": "gateway.read",
	"GET /api/v1/gateway/limit-hits": "gateway.read",
	"GET /api/v1/gateway/limit-buckets": "gateway.read",
	"GET /api/v1/gateway/limit-classes": "gateway.read",
	"GET /api/v1/gateway/limit-class-alerts": "gateway.read",
	"GET /api/v1/gateway/limit-class-incidents": "gateway.read",
	"GET /api/v1/gateway/limit-class-snoozes": "gateway.read",
	"POST /api/v1/gateway/limit-class-snoozes/notify": "gateway.operate",
	"POST /api/v1/gateway/limit-class-incidents/{id}/acknowledge": "gateway.operate",
	"POST /api/v1/gateway/limit-class-incidents/{id}/snooze": "gateway.operate",
	"POST /api/v1/gateway/limit-class-alerts/notify": "gateway.operate",
	"GET /api/v1/gateway/limit-alerts": "gateway.read",
	"POST /api/v1/gateway/limit-alerts/notify": "gateway.operate",
	"GET /api/v1/gateway/policy-hits": "gateway.read",
	"GET /api/v1/gateway/policy-alerts": "gateway.read",
	"POST /api/v1/gateway/policy-alerts/notify": "gateway.operate",
	"GET /api/v1/gateway/shadow-report": "gateway.read",
	"GET /api/v1/gateway/shadow-evaluate": "gateway.read",
	"GET /api/v1/plugins": "plugins.manage",
	"GET /api/v1/plugins/{name}": "plugins.manage",
	"PUT /api/v1/plugins/{name}/config": "plugins.manage",
	"POST /api/v1/plugins/{name}/enable": "plugins.manage",
	"POST /api/v1/plugins/{name}/disable": "plugins.manage",
	"GET /api/v1/plugins/{name}/health": "plugins.manage",
	"GET /api/v1/plugins/{name}/status": "plugins.manage",
	"GET /api/v1/routes": "gateway.read",
	"POST /api/v1/routes": "gateway.operate",
	"GET /api/v1/routes/{id}": "gateway.read",
	"PUT /api/v1/routes/{id}": "gateway.operate",
	"DELETE /api/v1/routes/{id}": "gateway.operate",
	"POST /api/v1/routes/{id}/enable": "gateway.operate",
	"POST /api/v1/routes/{id}/disable": "gateway.operate",
	"GET /api/v1/logs": "logs.read",
	"GET /api/v1/logs/stream": "logs.read",
	"GET /api/v1/metrics/system": "gateway.read",
	"GET /api/v1/ws/status": "gateway.read",
	"GET /api/v1/ws/metrics": "gateway.read",
	"GET /api/v1/ws/logs": "logs.read",
	"GET /api/v1/certificates": "certificates.manage",
	"POST /api/v1/certificates": "certificates.manage",
	"DELETE /api/v1/certificates/{id}": "certificates.manage",
	"POST /api/v1/enrollment/tokens": "enrollment.manage",
	"GET /api/v1/enrollment/tokens": "enrollment.manage",
	"DELETE /api/v1/enrollment/tokens/{id}": "enrollment.manage",
	"GET /api/v1/configuration-audit": "audit.read",
	"GET /api/v1/configuration-audit/verify": "audit.read",
	"POST /api/v1/backup": "backup.manage",
	"GET /api/v1/backup": "backup.manage",
	"POST /api/v1/backup/{id}/restore": "backup.manage",
	"GET /api/v1/revisions": "revisions.read",
	"GET /api/v1/revisions/diff": "revisions.read",
	"GET /api/v1/revisions/{id}": "revisions.read",
	"POST /api/v1/revisions/{id}/restore": "revisions.restore",
	"GET /api/v1/proposals": "proposals.read",
	"GET /api/v1/proposals/queue": "proposals.read",
	"GET /api/v1/proposals/queue/blocked-report": "proposals.read",
	"POST /api/v1/proposals/queue/notify-digest": "proposals.manage",
	"POST /api/v1/proposals/queue/approve-ready": "proposals.approve",
	"POST /api/v1/proposals/queue/apply-ready": "proposals.approve",
	"GET /api/v1/proposals/{id}": "proposals.read",
	"GET /api/v1/proposals/{id}/verify": "proposals.read",
	"GET /api/v1/proposals/{id}/readiness": "proposals.read",
	"GET /api/v1/proposals/{id}/explain-blocked": "proposals.read",
	"GET /api/v1/proposals/{id}/canary": "proposals.read",
	"GET /api/v1/proposals/{id}/canary/evaluate": "proposals.read",
	"POST /api/v1/proposals/{id}/canary/advance": "proposals.manage",
	"POST /api/v1/proposals/{id}/canary/reconcile": "proposals.manage",
	"POST /api/v1/proposals/{id}/canary/expand": "proposals.manage",
	"POST /api/v1/proposals/{id}/canary/complete": "proposals.manage",
	"POST /api/v1/proposals/{id}/approve": "proposals.approve",
	"POST /api/v1/proposals/{id}/apply": "proposals.approve",
	"POST /api/v1/proposals/{id}/promote": "proposals.approve",
	"POST /api/v1/proposals/{id}/reject": "proposals.approve",
	"GET /api/v1/notifications/deliveries": "notifications.read",
	"GET /api/v1/notifications/deliveries/{id}": "notifications.read",
	"POST /api/v1/notifications/deliveries/{id}/replay": "notifications.manage",
	"POST /api/v1/notifications/deliveries/replay-failed": "notifications.manage",
	"GET /api/v1/services": "gateway.read",
	"POST /api/v1/services": "gateway.operate",
	"PUT /api/v1/services/{name}": "gateway.operate",
	"DELETE /api/v1/services/{name}": "gateway.operate",
	"GET /api/v1/clients": "clients.manage",
	"POST /api/v1/clients": "clients.manage",
	"POST /api/v1/clients/{key}/enable": "clients.manage",
	"POST /api/v1/clients/{key}/disable": "clients.manage",
	"POST /api/v1/clients/{key}/rotate": "clients.manage",
	"GET /api/v1/clients/{key}": "clients.manage",
	"PATCH /api/v1/clients/{key}": "clients.manage",
	"PUT /api/v1/clients/{key}": "clients.manage",
	"DELETE /api/v1/clients/{key}": "clients.manage",
}

var managementPermissionMinimumRole = map[string]string{
	"gateway.read": managementRoleViewer,
	"proposals.read": managementRoleViewer,
	"gateway.operate": managementRoleOperator,
	"proposals.manage": managementRoleOperator,
	"notifications.manage": managementRoleOperator,
	"gateway.config.read": managementRoleAdmin,
	"gateway.config.write": managementRoleAdmin,
	"plugins.manage": managementRoleAdmin,
	"clients.manage": managementRoleAdmin,
	"certificates.manage": managementRoleAdmin,
	"enrollment.manage": managementRoleAdmin,
	"backup.manage": managementRoleAdmin,
	"revisions.read": managementRoleAdmin,
	"revisions.restore": managementRoleAdmin,
	"audit.read": managementRoleAdmin,
	"logs.read": managementRoleAdmin,
	"notifications.read": managementRoleAdmin,
	"proposals.approve": managementRoleAdmin,
}

// RegisterManagementRouteWithPermission registers an extension endpoint with
// an explicit permission. Extensions that use raw mux registration are denied
// by the management middleware and reported by ValidateManagementRoutePolicies.
func RegisterManagementRouteWithPermission(router *mux.Router, method, path, permission string, handler http.HandlerFunc) *mux.Route {
	if _, ok := managementPermissionMinimumRole[permission]; !ok {
		panic("unknown management permission: " + permission)
	}
	return router.HandleFunc(path, handler).Methods(method).Name("iket.permission:" + permission)
}

// ValidateManagementRoutePolicies verifies that every registered v1 management
// endpoint has a known, explicit permission declaration.
func ValidateManagementRoutePolicies(router *mux.Router) error {
	policies := buildManagementPolicyRegistry(router)
	return validateManagementPolicyRegistry(router, policies)
}

func managementPermissionAllows(role, permission string) bool {
	minimumRole, ok := managementPermissionMinimumRole[permission]
	return ok && managementRoleAllows(role, minimumRole)
}

// validateManagementPolicyRegistry reports every registered v1 route that
// lacks an explicit permission declaration or references an unknown permission.
func validateManagementPolicyRegistry(router *mux.Router, policies map[string]string) error {
	var problems []string
	_ = router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, err := route.GetPathTemplate()
		if err != nil || !strings.HasPrefix(path, "/api/v1/") {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			problems = append(problems, "route has no explicit HTTP method: "+path)
			return nil
		}
		for _, method := range methods {
			key := managementPolicyKey(method, path)
			permission, ok := policies[key]
			if !ok {
				problems = append(problems, "missing permission: "+key)
				continue
			}
			if _, ok := managementPermissionMinimumRole[permission]; !ok {
				problems = append(problems, fmt.Sprintf("unknown permission %q: %s", permission, key))
			}
		}
		return nil
	})
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("management route policy validation failed: %s", strings.Join(problems, "; "))
}
