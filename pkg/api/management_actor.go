package api

import (
	"context"
	"net/http"
	"strings"
)

type managementActorContextKey struct{}

const unknownManagementActor = "management-api"

// managementActorFromContext returns only a principal installed by the
// management authentication middleware. It never reads caller-controlled
// headers, query parameters, or request bodies.
func managementActorFromContext(ctx context.Context) string {
	if ctx != nil {
		if actor, ok := ctx.Value(managementActorContextKey{}).(string); ok {
			if actor = strings.TrimSpace(actor); actor != "" {
				return actor
			}
		}
	}
	return unknownManagementActor
}

func managementActorFromRequest(r *http.Request) string {
	if r == nil {
		return unknownManagementActor
	}
	return managementActorFromContext(r.Context())
}
