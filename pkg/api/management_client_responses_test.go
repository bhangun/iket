package api

import "testing"

func TestClientAddResponseDataIncludesGeneratedOneTimeSecret(t *testing.T) {
	issue := newClientAPIKeyIssue("iket_live_generated_test_key", true)
	event := ClientLifecycleEvent{
		ClientID:       "client-a",
		KeyFingerprint: apiKeyFingerprint("iket_live_generated_test_key"),
	}
	data := clientAddResponseData(map[string]interface{}{"client_id": "client-a"}, event, issue)

	if data["client_id"] != "client-a" {
		t.Fatalf("expected client_id in add response, got %+v", data)
	}
	if data["api_key"] != "iket_live_generated_test_key" || data["one_time_secret"] != true {
		t.Fatalf("expected generated one-time secret in add response, got %+v", data)
	}
	if data["generated_key"] != true || data["key_fingerprint"] != event.KeyFingerprint {
		t.Fatalf("expected generated add key metadata, got %+v", data)
	}
}

func TestClientRotateResponseDataRedactsProvidedSecret(t *testing.T) {
	issue := newClientAPIKeyIssue("manual-rotated-key", false)
	event := ClientLifecycleEvent{
		ClientID:          "client-a",
		OldKeyFingerprint: apiKeyFingerprint("old-key"),
		KeyFingerprint:    apiKeyFingerprint("manual-rotated-key"),
	}
	data := clientRotateResponseData(event, issue)

	if data["client_id"] != "client-a" || data["old_key_fingerprint"] != event.OldKeyFingerprint {
		t.Fatalf("expected rotation identity metadata, got %+v", data)
	}
	if data["generated_key"] != false || data["key_fingerprint"] != event.KeyFingerprint {
		t.Fatalf("expected provided rotation key metadata, got %+v", data)
	}
	if _, ok := data["api_key"]; ok {
		t.Fatalf("provided rotation secret must not be echoed, got %+v", data)
	}
	if _, ok := data["one_time_secret"]; ok {
		t.Fatalf("provided rotation secret must not be marked one-time, got %+v", data)
	}
}
