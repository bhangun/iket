package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestExecuteJSONCommandSuccessEnvelope(t *testing.T) {
	output := captureStdout(t, func() {
		if err := executeJSONCommand("update", "/bin/sh", "-c", "printf 'hello'"); err != nil {
			t.Fatalf("executeJSONCommand returned error: %v", err)
		}
	})

	var result commandExecutionResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatalf("json.Unmarshal returned error: %v\noutput=%s", err, output)
	}
	if !result.Success || result.ExitCode != 0 {
		t.Fatalf("expected successful envelope, got %#v", result)
	}
	if result.Operation != "update" {
		t.Fatalf("expected operation update, got %#v", result)
	}
	if result.Stdout != "hello" {
		t.Fatalf("expected stdout hello, got %#v", result)
	}
}

func TestExecuteJSONCommandFailureEnvelope(t *testing.T) {
	output := captureStdout(t, func() {
		err := executeJSONCommand("migrate", "/bin/sh", "-c", "printf 'bad' >&2; exit 7")
		if err == nil {
			t.Fatalf("expected executeJSONCommand to return error")
		}
		var exitErr cliExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("expected cliExitError, got %T", err)
		}
		if exitErr.Code != 7 {
			t.Fatalf("expected exit code 7, got %d", exitErr.Code)
		}
	})

	var result commandExecutionResult
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatalf("json.Unmarshal returned error: %v\noutput=%s", err, output)
	}
	if result.Success {
		t.Fatalf("expected failure envelope, got %#v", result)
	}
	if result.ExitCode != 7 {
		t.Fatalf("expected exit code 7, got %#v", result)
	}
	if !strings.Contains(result.Stderr, "bad") {
		t.Fatalf("expected stderr to contain bad, got %#v", result)
	}
}
