package upstream

import (
	"strings"

	"github.com/bhangun/iket/pkg/core/engine"
)

// upstreamURLFromContext reads the stable execution-state contract populated by
// runtime.HTTPMiddleware. The map fallback preserves compatibility with older
// callers that supplied route maps directly.
func upstreamURLFromContext(ctx *engine.ExecutionContext, route interface{}) string {
	if ctx != nil {
		if value, ok := ctx.GetState("upstream_url"); ok {
			if upstream, ok := value.(string); ok {
				if upstream = strings.TrimSpace(upstream); upstream != "" {
					return upstream
				}
			}
		}
	}
	if routeMap, ok := route.(map[string]interface{}); ok {
		if upstream, ok := routeMap["upstream"].(string); ok {
			return strings.TrimSpace(upstream)
		}
	}
	return ""
}
