package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
)

type commandExecutionResult struct {
	Operation string `json:"operation"`
	Command   string `json:"command"`
	Success   bool   `json:"success"`
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout,omitempty"`
	Stderr    string `json:"stderr,omitempty"`
	Error     string `json:"error,omitempty"`
}

type cliExitError struct {
	Code int
}

func (e cliExitError) Error() string {
	return "command exited"
}

func executeJSONCommand(operation string, command string, args ...string) error {
	result := commandExecutionResult{
		Operation: operation,
		Command:   formatShellCommand(command, args...),
	}

	cmd := exec.Command(command, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Stdin = os.Stdin

	err := cmd.Run()
	result.Stdout = stdout.String()
	result.Stderr = stderr.String()
	result.Success = err == nil
	result.ExitCode = exitCodeFromError(err)
	if err != nil {
		result.Error = err.Error()
	}

	if encodeErr := printJSON(result); encodeErr != nil {
		return encodeErr
	}
	if err != nil {
		return cliExitError{Code: result.ExitCode}
	}
	return nil
}

func exitCodeFromError(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr != nil {
		return exitErr.ExitCode()
	}
	return 1
}

func printJSON(value any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
