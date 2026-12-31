package api

import (
	"strings"
	"testing"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

func TestCryptoRandAPIKeyGeneratorUsesDefaultIketPrefix(t *testing.T) {
	key, err := (CryptoRandAPIKeyGenerator{}).GenerateAPIKey()
	if err != nil {
		t.Fatalf("failed to generate API key: %v", err)
	}
	if !strings.HasPrefix(key, defaultAPIKeyPrefix) {
		t.Fatalf("expected generated key to use %q prefix, got %q", defaultAPIKeyPrefix, key)
	}
	if len(strings.TrimPrefix(key, defaultAPIKeyPrefix)) < 32 {
		t.Fatalf("generated key payload is too short: %q", key)
	}
}

func TestIssueClientAPIKeyGeneratesTrimmedOneTimeSecret(t *testing.T) {
	api := &ManagementAPI{apiKeyGenerator: fixedAPIKeyGenerator{key: " iket_live_generated_test_key "}}

	issue, err := api.issueClientAPIKey("", false)
	if err != nil {
		t.Fatalf("expected generated API key issue, got error: %v", err)
	}
	if issue.Plaintext != "iket_live_generated_test_key" || !issue.Generated {
		t.Fatalf("expected trimmed generated issue, got %+v", issue)
	}
	if issue.Fingerprint != apiKeyFingerprint("iket_live_generated_test_key") {
		t.Fatalf("expected generated key fingerprint, got %+v", issue)
	}

	fields := issue.responseFields()
	if fields["api_key"] != "iket_live_generated_test_key" || fields["one_time_secret"] != true {
		t.Fatalf("expected generated key to be returned as one-time secret, got %+v", fields)
	}
}

func TestIssueClientAPIKeyRedactsProvidedSecretFromResponse(t *testing.T) {
	issue, err := (&ManagementAPI{}).issueClientAPIKey(" manual-key ", false)
	if err != nil {
		t.Fatalf("expected provided API key issue, got error: %v", err)
	}
	if issue.Plaintext != "manual-key" || issue.Generated {
		t.Fatalf("expected trimmed provided issue, got %+v", issue)
	}

	fields := issue.responseFields()
	if fields["generated_key"] != false {
		t.Fatalf("expected generated_key=false for provided secret, got %+v", fields)
	}
	if fields["key_fingerprint"] != apiKeyFingerprint("manual-key") {
		t.Fatalf("expected provided key fingerprint, got %+v", fields)
	}
	if _, ok := fields["api_key"]; ok {
		t.Fatalf("provided secrets must not be echoed in responses, got %+v", fields)
	}
	if _, ok := fields["one_time_secret"]; ok {
		t.Fatalf("provided secrets must not be marked as one-time response secrets, got %+v", fields)
	}
}

func TestIssueClientAPIKeyRejectsProvidedSecretWhenGenerateRequested(t *testing.T) {
	_, err := (&ManagementAPI{}).issueClientAPIKey("manual-key", true)
	if coreerrors.CodeOf(err) != coreerrors.CodeClientInvalid {
		t.Fatalf("expected client invalid error for conflicting API key request, got %v", err)
	}
}
