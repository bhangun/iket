package main

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRedeemEnrollmentRejectsPlainHTTPBeforeSendingToken(t *testing.T) {
	bundle := enrollmentBundle{
		Token:     "enrollment-id.secret",
		ServerURL: "https://gateway.example.test:8443",
		EnrollURL: "http://gateway.example.test:9444/api/v1/enroll",
	}
	_, err := redeemEnrollment(bundle, "test-csr")
	if err == nil || !strings.Contains(err.Error(), "absolute HTTPS URL") {
		t.Fatalf("expected HTTPS validation error, got %v", err)
	}
}

func TestRedeemEnrollmentDoesNotFollowRedirects(t *testing.T) {
	var destinationRequests atomic.Int32
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destinationRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()

	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/enroll", http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: source.Certificate().Raw,
	})
	bundle := enrollmentBundle{
		Token:     "enrollment-id.secret",
		ServerURL: source.URL,
		EnrollURL: source.URL + "/api/v1/enroll",
		CAPEM:     string(caPEM),
	}

	_, err := redeemEnrollment(bundle, "test-csr")
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect rejection, got %v", err)
	}
	if got := destinationRequests.Load(); got != 0 {
		t.Fatalf("expected redirect destination not to receive enrollment token, got %d requests", got)
	}
}

func TestValidateEnrollmentHTTPSURL(t *testing.T) {
	if _, err := validateEnrollmentHTTPSURL("http://gateway.example.test/enroll", "enroll_url"); err == nil {
		t.Fatal("expected plain HTTP URL to be rejected")
	}
	if _, err := validateEnrollmentHTTPSURL("https://user:pass@gateway.example.test/enroll", "enroll_url"); err == nil {
		t.Fatal("expected URL userinfo to be rejected")
	}
	if _, err := validateEnrollmentHTTPSURL("https://gateway.example.test/enroll#fragment", "enroll_url"); err == nil {
		t.Fatal("expected URL fragment to be rejected")
	}
	if _, err := validateEnrollmentHTTPSURL("https://gateway.example.test/enroll", "enroll_url"); err != nil {
		t.Fatalf("expected valid HTTPS URL, got %v", err)
	}
}
