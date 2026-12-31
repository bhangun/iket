package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"

	"github.com/bhangun/iket/pkg/config"
)

func corsPreflight(origin, method, headers string) *http.Request {
	req := httptest.NewRequest(http.MethodOptions, "/api/v1/gateway/status", nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", method)
	if headers != "" {
		req.Header.Set("Access-Control-Request-Headers", headers)
	}
	return req
}

func TestManagementCORSRequiresExplicitOrigin(t *testing.T) {
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{})
	nextCalled := false
	handler := api.managementCORSMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, corsPreflight("https://console.example.com", http.MethodGet, "Authorization"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected denied preflight without CORS config, got %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("expected no allow-origin header, got %q", got)
	}
	if nextCalled {
		t.Fatal("unconfigured preflight must not reach the management handler")
	}
}

func TestManagementCORSAllowsOnlyConfiguredOriginMethodsAndHeaders(t *testing.T) {
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{
		ManagementCORS: &config.CORSConfig{
			AllowedOrigins: []string{"https://console.example.com"},
			AllowedMethods: []string{"GET", "POST"},
			AllowedHeaders: []string{"Authorization", "Content-Type"},
			AllowCredentials: true,
			MaxAge: 600,
		},
	})
	handler := api.managementCORSMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	t.Run("valid preflight", func(t *testing.T) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, corsPreflight("https://console.example.com", http.MethodGet, "Authorization, Content-Type"))
		if rec.Code != http.StatusNoContent { t.Fatalf("expected 204, got %d", rec.Code) }
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example.com" { t.Fatalf("unexpected origin %q", got) }
		if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" { t.Fatalf("expected credentials true, got %q", got) }
		if got := rec.Header().Get("Access-Control-Max-Age"); got != "600" { t.Fatalf("expected max age 600, got %q", got) }
		if got := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(got, "GET") || !strings.Contains(got, "POST") { t.Fatalf("unexpected methods %q", got) }
		if got := rec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(got, "Authorization") || !strings.Contains(got, "Content-Type") { t.Fatalf("unexpected headers %q", got) }
	})
	t.Run("unlisted origin", func(t *testing.T) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, corsPreflight("https://evil.example.com", http.MethodGet, "Authorization"))
		if rec.Code != http.StatusForbidden { t.Fatalf("expected 403, got %d", rec.Code) }
	})
	t.Run("unlisted method", func(t *testing.T) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, corsPreflight("https://console.example.com", http.MethodDelete, "Authorization"))
		if rec.Code != http.StatusMethodNotAllowed { t.Fatalf("expected 405, got %d", rec.Code) }
	})
	t.Run("unlisted request header", func(t *testing.T) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, corsPreflight("https://console.example.com", http.MethodGet, "X-Admin-Override"))
		if rec.Code != http.StatusForbidden { t.Fatalf("expected 403, got %d", rec.Code) }
	})
}

func TestManagementCORSDoesNotGrantEnrollmentOrigin(t *testing.T) {
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{
		ManagementCORS: &config.CORSConfig{AllowedOrigins: []string{"https://console.example.com"}},
		EnrollmentCORS: &config.CORSConfig{AllowedOrigins: []string{"https://enroll.example.com"}},
	})
	management := api.managementCORSMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	enrollment := api.enrollmentCORSMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))

	managementRec := httptest.NewRecorder()
	management.ServeHTTP(managementRec, corsPreflight("https://enroll.example.com", http.MethodPost, "Content-Type"))
	if managementRec.Code != http.StatusForbidden { t.Fatalf("management accepted enrollment origin: %d", managementRec.Code) }

	enrollmentRec := httptest.NewRecorder()
	enrollment.ServeHTTP(enrollmentRec, corsPreflight("https://console.example.com", http.MethodPost, "Content-Type"))
	if enrollmentRec.Code != http.StatusForbidden { t.Fatalf("enrollment accepted management origin: %d", enrollmentRec.Code) }
}

func TestEnrollmentCORSAllowsOnlyPost(t *testing.T) {
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{
		EnrollmentCORS: &config.CORSConfig{AllowedOrigins: []string{"https://enroll.example.com"}},
	})
	handler := api.enrollmentCORSMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, corsPreflight("https://enroll.example.com", http.MethodGet, "Content-Type"))
	if rec.Code != http.StatusMethodNotAllowed { t.Fatalf("expected enrollment GET preflight to fail, got %d", rec.Code) }
}

func TestManagementCORSPreflightRunsThroughRegisteredRouter(t *testing.T) {
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{
		ManagementCORS: &config.CORSConfig{AllowedOrigins: []string{"https://console.example.com"}},
	})
	router := mux.NewRouter()
	api.RegisterRoutes(router)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, corsPreflight("https://console.example.com", http.MethodGet, "Authorization"))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected registered-router preflight to return 204, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestEnrollmentCORSPreflightRunsThroughRegisteredRouter(t *testing.T) {
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{
		EnrollmentCORS: &config.CORSConfig{AllowedOrigins: []string{"https://enroll.example.com"}},
	})
	router := mux.NewRouter()
	api.RegisterEnrollmentRoutes(router)

	req := httptest.NewRequest(http.MethodOptions, "/api/v1/enroll", nil)
	req.Header.Set("Origin", "https://enroll.example.com")
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	req.Header.Set("Access-Control-Request-Headers", "Content-Type")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected enrollment preflight to return 204, got %d: %s", rec.Code, rec.Body.String())
	}
}
