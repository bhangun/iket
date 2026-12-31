package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	gatewayruntime "github.com/bhangun/iket/pkg/core/runtime"
	"github.com/bhangun/iket/pkg/logging"
)

func TestConfigChangeSummaryReportsChangedFields(t *testing.T) {
	current := &config.Config{
		Server:  config.ServerConfig{Port: 8080},
		Storage: config.StorageConfig{Mode: "postgres"},
	}
	next := &config.Config{
		Server:  config.ServerConfig{Port: 9090},
		Storage: config.StorageConfig{Mode: "postgres"},
	}

	summary := configChangeSummary(current, next)
	changedCount, ok := summary["changed_count"].(int)
	if !ok {
		t.Fatalf("expected changed_count to be an int, got %T", summary["changed_count"])
	}
	if changedCount == 0 {
		t.Fatalf("expected at least one changed field")
	}

	fields, ok := summary["changed_fields"].([]string)
	if !ok {
		t.Fatalf("expected changed_fields to be []string, got %T", summary["changed_fields"])
	}
	found := false
	for _, field := range fields {
		if field == "server.port" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected changed_fields to include server.port, got %v", fields)
	}
}

func TestServiceChangeSummaryReportsAddedRemovedAndUpdated(t *testing.T) {
	current := &config.Config{
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name:     "identity",
					Host:     "http://identity:8080",
					BasePath: "/v1",
					Routes: []config.RouterConfig{
						{Path: "/auth/{rest:.*}", Methods: []string{"GET"}},
						{Path: "/auth/{rest:.*}", Methods: []string{"POST"}},
					},
				},
			},
		}},
		Security: config.SecurityConfig{
			LimitAlertBucketClasses: map[string]config.LimitAlertBucketClassConfig{
				"vip-jwt": {
					KeyType:     "jwt_sub",
					BucketRegex: "^vip-",
				},
			},
		},
	}
	next := &config.Config{
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{
				{
					Name:     "identity",
					Host:     "http://identity-v2:8080",
					BasePath: "/v1",
					Routes: []config.RouterConfig{
						{Path: "/auth/{rest:.*}", Methods: []string{"GET"}},
						{Path: "/profile", Methods: []string{"GET"}},
					},
				},
				{
					Name: "billing",
					Host: "http://billing:8080",
					Routes: []config.RouterConfig{
						{Path: "/invoices", Methods: []string{"GET"}},
					},
				},
			},
		}},
	}

	summary := serviceChangeSummary(current, next)

	addedServices, ok := summary["added_services"].([]string)
	if !ok {
		t.Fatalf("expected added_services to be []string, got %T", summary["added_services"])
	}
	if len(addedServices) != 1 || addedServices[0] != "billing" {
		t.Fatalf("unexpected added services: %v", addedServices)
	}

	updatedServices, ok := summary["updated_services"].([]string)
	if !ok {
		t.Fatalf("expected updated_services to be []string, got %T", summary["updated_services"])
	}
	if len(updatedServices) != 1 || updatedServices[0] != "identity" {
		t.Fatalf("unexpected updated services: %v", updatedServices)
	}

	removedRoutes, ok := summary["removed_routes"].([]map[string]interface{})
	if !ok {
		t.Fatalf("expected removed_routes to be []map[string]interface{}, got %T", summary["removed_routes"])
	}
	if len(removedRoutes) != 1 {
		t.Fatalf("expected one removed route, got %v", removedRoutes)
	}

	addedRoutes, ok := summary["added_routes"].([]map[string]interface{})
	if !ok {
		t.Fatalf("expected added_routes to be []map[string]interface{}, got %T", summary["added_routes"])
	}
	if len(addedRoutes) != 2 {
		t.Fatalf("expected two added routes, got %v", addedRoutes)
	}
}

func TestCreateServiceDryRunDoesNotMutateLiveConfig(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "identity",
				Host: "http://identity-old:8080",
				Routes: []config.RouterConfig{{
					Path:    "/auth",
					Methods: []string{"GET"},
					Backends: []config.Backend{{
						URLPattern: "/auth",
					}},
				}},
			}},
		}},
	}
	gw := mustTestGateway(t, cfg)
	api := NewManagementAPI(gw, logging.NewLogger(false), nil)

	body := strings.NewReader(`{"services":[{"name":"identity","host":"http://identity-new:8080","routes":[{"path":"/profile","methods":["GET"]}]}]}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/services?dry_run=true", body)
	resp := httptest.NewRecorder()
	api.createService(resp, req)

	if resp.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.Code, resp.Body.String())
	}
	live := gw.GetConfig()
	service := live.Services[0].Services[0]
	if service.Host != "http://identity-old:8080" {
		t.Fatalf("dry run mutated service host: %q", service.Host)
	}
	if len(service.Routes) != 1 || service.Routes[0].Path != "/auth" {
		t.Fatalf("dry run mutated service routes: %+v", service.Routes)
	}
}

func TestRouteChangeSummaryReportsUpdateFields(t *testing.T) {
	service := config.Service{Name: "identity", BasePath: "/v1"}
	current := &config.RouterConfig{
		Path:      "/auth/{rest:.*}",
		Methods:   []string{"GET"},
		StripPath: true,
	}
	next := &config.RouterConfig{
		Path:        "/auth/{rest:.*}",
		Methods:     []string{"GET", "POST"},
		StripPath:   false,
		RequireAuth: true,
	}

	summary := routeChangeSummary(current, next, service)
	if summary["action"] != "update" {
		t.Fatalf("expected update action, got %v", summary["action"])
	}
	changedFields, ok := summary["changed_fields"].([]string)
	if !ok {
		t.Fatalf("expected changed_fields to be []string, got %T", summary["changed_fields"])
	}
	if len(changedFields) == 0 {
		t.Fatalf("expected changed fields for route update")
	}
}

func TestConfigChangeSummaryReportsSectionNamesInConfigStyle(t *testing.T) {
	current := &config.Config{
		Server: config.ServerConfig{Port: 8080},
	}
	next := &config.Config{
		Server:  config.ServerConfig{Port: 8080},
		Storage: config.StorageConfig{Mode: "postgres"},
	}

	summary := configChangeSummary(current, next)
	sections, ok := summary["changed_sections"].([]string)
	if !ok {
		t.Fatalf("expected changed_sections to be []string, got %T", summary["changed_sections"])
	}
	found := false
	for _, section := range sections {
		if section == "storage" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected changed_sections to include storage, got %v", sections)
	}
}

func TestUpdateGatewayConfigReturnsManagedErrorWhenConfigUnavailable(t *testing.T) {
	api := &ManagementAPI{
		gateway: &gatewayruntime.Gateway{},
		logger:  logging.NewLogger(false),
	}

	req := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config", strings.NewReader(`{"server":{"port":8080}}`))
	resp := httptest.NewRecorder()
	api.updateGatewayConfig(resp, req)

	if resp.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d: %s", resp.Code, resp.Body.String())
	}
	var payload ErrorResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if payload.Error.Code != coreerrors.CodeConfigNotAvailable {
		t.Fatalf("expected code %s, got %s", coreerrors.CodeConfigNotAvailable, payload.Error.Code)
	}
}

func TestEnrollmentEndpointsReturnManagedErrorWhenConfigUnavailable(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get working directory: %v", err)
	}
	tempDir := t.TempDir()
	if err := os.Chdir(tempDir); err != nil {
		t.Fatalf("failed to chdir temp dir: %v", err)
	}
	defer func() {
		_ = os.Chdir(wd)
	}()

	api := &ManagementAPI{
		gateway: &gatewayruntime.Gateway{},
		logger:  logging.NewLogger(false),
	}
	tokenRecord := enrollmentTokenRecord{
		ID:        "0123456789ab",
		Name:      "iket",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	if err := saveEnrollmentTokenRecord(tokenRecord); err != nil {
		t.Fatalf("failed to save test enrollment token: %v", err)
	}

	tests := []struct {
		name    string
		handler func(http.ResponseWriter, *http.Request)
		request *http.Request
	}{
		{
			name:    "create token",
			handler: api.createEnrollmentToken,
			request: httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/tokens", strings.NewReader(`{"name":"iket"}`)),
		},
		{
			name:    "redeem token",
			handler: api.enrollClientCertificate,
			request: httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/certificates", strings.NewReader(`{"token":"0123456789ab.secret","csr_pem":"not-a-csr"}`)),
		},
		{
			name:    "list tokens",
			handler: api.listEnrollmentTokens,
			request: httptest.NewRequest(http.MethodGet, "/api/v1/enrollment/tokens", nil),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := httptest.NewRecorder()
			tt.handler(resp, tt.request)
			if resp.Code != http.StatusInternalServerError {
				t.Fatalf("expected 500, got %d: %s", resp.Code, resp.Body.String())
			}
			var payload ErrorResponse
			if err := json.Unmarshal(resp.Body.Bytes(), &payload); err != nil {
				t.Fatalf("failed to decode response: %v", err)
			}
			if payload.Error.Code != coreerrors.CodeConfigNotAvailable {
				t.Fatalf("expected code %s, got %s", coreerrors.CodeConfigNotAvailable, payload.Error.Code)
			}
		})
	}
}

func TestBuildGatewayConfigCandidateReplaceClearsOmittedFields(t *testing.T) {
	current := gatewayConfigCandidateTestConfig()

	candidate, err := buildGatewayConfigCandidate(current, "replace", map[string]interface{}{
		"server": map[string]interface{}{"port": 9090},
	})
	if err != nil {
		t.Fatalf("failed to build replacement candidate: %v", err)
	}
	if candidate.Server.Port != 9090 {
		t.Fatalf("expected replacement port 9090, got %d", candidate.Server.Port)
	}
	if len(candidate.Services) != 0 {
		t.Fatalf("replace candidate kept omitted services: %+v", candidate.Services)
	}
	if len(current.Services) == 0 {
		t.Fatalf("source config was mutated")
	}
}

func TestBuildGatewayConfigCandidateMergeKeepsOmittedFields(t *testing.T) {
	current := gatewayConfigCandidateTestConfig()

	candidate, err := buildGatewayConfigCandidate(current, "merge", map[string]interface{}{
		"server": map[string]interface{}{"port": 9090},
	})
	if err != nil {
		t.Fatalf("failed to build merged candidate: %v", err)
	}
	if candidate.Server.Port != 9090 {
		t.Fatalf("expected merged port 9090, got %d", candidate.Server.Port)
	}
	if len(candidate.Services) != 1 || len(candidate.Services[0].Services) != 1 {
		t.Fatalf("merge candidate dropped omitted services: %+v", candidate.Services)
	}
	if current.Server.Port != 8080 {
		t.Fatalf("source config was mutated: port %d", current.Server.Port)
	}
}
