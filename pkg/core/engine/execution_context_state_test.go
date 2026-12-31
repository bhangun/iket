package engine

import (
	"context"
	"testing"
)

func TestExecutionContextSetStateInitializesNilState(t *testing.T) {
	ctx := &ExecutionContext{Context: context.Background()}
	ctx.SetState("key", "value")
	value, ok := ctx.GetState("key")
	if !ok || value != "value" {
		t.Fatalf("GetState() = (%v, %v), want (value, true)", value, ok)
	}
}

func TestExecutionContextSetStateIsSafeOnNilReceiver(t *testing.T) {
	var ctx *ExecutionContext
	ctx.SetState("key", "value")
}
