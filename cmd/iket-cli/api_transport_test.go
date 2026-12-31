package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestAPIClientDoesNotFollowRedirects(t *testing.T) {
	var destinationRequests atomic.Int32
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destinationRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()

	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/credential-target", http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	client, err := NewAPIClient(source.URL, true, "", "", "")
	if err != nil {
		t.Fatalf("create API client: %v", err)
	}

	if _, err := client.Do(http.MethodGet, "/admin", nil); err == nil {
		t.Fatal("expected redirect to be rejected")
	}
	if got := destinationRequests.Load(); got != 0 {
		t.Fatalf("expected redirect destination not to receive a request, got %d", got)
	}
}

func TestAPIClientOpenStreamDoesNotFollowRedirects(t *testing.T) {
	var destinationRequests atomic.Int32
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destinationRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()

	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"/stream-target", http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	client, err := NewAPIClient(source.URL, true, "", "", "")
	if err != nil {
		t.Fatalf("create API client: %v", err)
	}

	resp, err := client.OpenStream("/stream")
	if err == nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatal("expected stream redirect to be rejected")
	}
	if got := destinationRequests.Load(); got != 0 {
		t.Fatalf("expected redirect destination not to receive a request, got %d", got)
	}
}
