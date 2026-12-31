package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/gorilla/mux"
)

func TestGetRevisionRedactsSecretsWithoutChangingStoredSnapshot(t *testing.T) {
	originalDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(originalDir); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			EnableBasicAuth: true,
			BasicAuthUsers: map[string]string{"admin": "basic-secret"},
			Clients:        map[string]string{"service-a": "client-secret"},
			Jwt:            config.JWTConfig{Secret: "jwt-secret"},
		},
	}
	id, err := saveConfigRevision("test", "secret-bearing snapshot", "", "", nil, cfg)
	if err != nil {
		t.Fatal(err)
	}

	gw := newRuntimeManagementTestGateway(t, cfg)
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/revisions/"+id, nil)
	request = mux.SetURLVars(request, map[string]string{"id": id})
	response := httptest.NewRecorder()

	api.getRevision(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET revision status = %d: %s", response.Code, response.Body.String())
	}

	var payload struct {
		Config config.Config `json:"config"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Config.Security.Jwt.Secret != "REDACTED" {
		t.Errorf("JWT secret = %q, want REDACTED", payload.Config.Security.Jwt.Secret)
	}
	if len(payload.Config.Security.BasicAuthUsers) != 0 {
		t.Errorf("Basic Auth users were exposed: %#v", payload.Config.Security.BasicAuthUsers)
	}
	if len(payload.Config.Security.Clients) != 0 {
		t.Errorf("client credentials were exposed: %#v", payload.Config.Security.Clients)
	}

	// The stored snapshot must remain complete so a restore is lossless.
	stored, err := loadConfigRevision(id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Config.Security.Jwt.Secret != "jwt-secret" {
		t.Fatal("stored revision JWT secret was changed by response redaction")
	}
	if stored.Config.Security.BasicAuthUsers["admin"] != "basic-secret" {
		t.Fatal("stored revision Basic Auth credentials were changed by response redaction")
	}
	if stored.Config.Security.Clients["service-a"] != "client-secret" {
		t.Fatal("stored revision client credentials were changed by response redaction")
	}
}
