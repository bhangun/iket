package api

import (
	"strings"
	"testing"
)

func TestDecodeSingleJSONAcceptsOneValue(t *testing.T) {
	var payload struct {
		Name string `json:"name"`
	}
	if err := decodeSingleJSON(strings.NewReader(`{"name":"client"}`), &payload); err != nil {
		t.Fatalf("decodeSingleJSON returned error: %v", err)
	}
	if payload.Name != "client" {
		t.Fatalf("decoded name = %q, want client", payload.Name)
	}
}

func TestDecodeSingleJSONAcceptsTrailingWhitespace(t *testing.T) {
	var payload map[string]string
	if err := decodeSingleJSON(strings.NewReader("{\"name\":\"client\"} \n\t"), &payload); err != nil {
		t.Fatalf("decodeSingleJSON rejected trailing whitespace: %v", err)
	}
}

func TestDecodeSingleJSONRejectsTrailingJSONValue(t *testing.T) {
	var payload map[string]string
	if err := decodeSingleJSON(strings.NewReader(`{"name":"client"} {"admin":true}`), &payload); err == nil {
		t.Fatal("expected trailing JSON value to be rejected")
	}
}

func TestDecodeSingleJSONRejectsTrailingGarbage(t *testing.T) {
	var payload map[string]string
	if err := decodeSingleJSON(strings.NewReader(`{"name":"client"} unexpected`), &payload); err == nil {
		t.Fatal("expected trailing non-JSON data to be rejected")
	}
}

func TestDecodeSingleJSONRejectsEmptyBody(t *testing.T) {
	var payload map[string]string
	if err := decodeSingleJSON(strings.NewReader("  "), &payload); err == nil {
		t.Fatal("expected empty body to be rejected")
	}
}
