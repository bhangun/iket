package upstream

import (
	"context"
	"testing"

	"github.com/bhangun/iket/pkg/core/engine"
)

func TestUpstreamURLFromContextPrefersCompiledRouteContract(t *testing.T) {
	ctx := engine.NewExecutionContext(context.Background(), "request-1", "", "route-1")
	ctx.SetState("upstream_url", " http://service.internal:8080 ")
	// The compiled route is a typed struct, not a map. The middleware publishes
	// its upstream separately so the plugin remains decoupled from compiler.
	if got := upstreamURLFromContext(ctx, struct{ Upstream string }{Upstream: "http://ignored"}); got != "http://service.internal:8080" {
		t.Fatalf("unexpected upstream URL: %q", got)
	}
}

func TestUpstreamURLFromContextFallsBackToLegacyRouteMap(t *testing.T) {
	ctx := engine.NewExecutionContext(context.Background(), "request-2", "", "route-2")
	route := map[string]interface{}{"upstream": " http://legacy.internal "}
	if got := upstreamURLFromContext(ctx, route); got != "http://legacy.internal" {
		t.Fatalf("unexpected fallback upstream URL: %q", got)
	}
}

func TestUpstreamURLFromContextRejectsMissingOrWrongType(t *testing.T) {
	ctx := engine.NewExecutionContext(context.Background(), "request-3", "", "route-3")
	ctx.SetState("upstream_url", 42)
	if got := upstreamURLFromContext(ctx, map[string]interface{}{}); got != "" {
		t.Fatalf("expected empty upstream URL, got %q", got)
	}
}
