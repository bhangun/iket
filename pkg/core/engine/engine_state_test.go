package engine

import (
	"context"
	"testing"
)

func TestExecutePreservesStatePreparedBeforePipeline(t *testing.T) {
	exec := NewExecutionContext(context.Background(), "request-1", "127.0.0.1", "route-1")
	exec.SetState("http_request", "request")
	exec.SetState("upstream_url", "http://service.internal")

	engine := NewEngine(nil, nil)
	if err := engine.Execute(exec, nil); err != nil {
		t.Fatalf("execute empty pipeline: %v", err)
	}

	for key, want := range map[string]interface{}{
		"http_request": "request",
		"upstream_url": "http://service.internal",
	} {
		got, ok := exec.GetState(key)
		if !ok || got != want {
			t.Errorf("state %q lost before pipeline: got=%v present=%v want=%v", key, got, ok, want)
		}
	}
}
