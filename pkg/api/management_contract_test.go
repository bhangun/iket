package api

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

// TestManagementAPIDocumentationMatchesRegisteredRoutes makes the public
// endpoint inventory part of the Go test contract. A route added or removed
// without updating docs/API_SPECIFICATION.md fails CI, as does a minimum-role
// mismatch between the documentation and the runtime permission registry.
func TestManagementAPIDocumentationMatchesRegisteredRoutes(t *testing.T) {
	t.Parallel()

	router := mux.NewRouter()
	api := &ManagementAPI{}
	api.RegisterRoutes(router)

	if err := ValidateManagementRoutePolicies(router); err != nil {
		t.Fatalf("management routes must have valid explicit permissions: %v", err)
	}

	policies := buildManagementPolicyRegistry(router)
	registered := make(map[string]string)

	err := router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		path, err := route.GetPathTemplate()
		if err != nil || !strings.HasPrefix(path, "/api/v1/") {
			return nil
		}

		methods, err := route.GetMethods()
		if err != nil {
			return nil
		}

		// Optional enterprise/plugin routes are registered through the
		// named extension helper. They have their own extension contract and
		// are intentionally excluded from the community API inventory.
		if strings.HasPrefix(route.GetName(), "iket.permission:") {
			return nil
		}

		for _, method := range methods {
			// OPTIONS is a CORS preflight catch-all, not a documented API
			// operation. It is deliberately handled before auth middleware.
			if method == "OPTIONS" {
				continue
			}

			key := managementPolicyKey(method, path)
			permission, ok := policies[key]
			if !ok {
				t.Errorf("registered endpoint %s has no permission", key)
				continue
			}
			minimumRole, ok := managementPermissionMinimumRole[permission]
			if !ok {
				t.Errorf("registered endpoint %s references unknown permission %q", key, permission)
				continue
			}

			documentedPath := strings.TrimPrefix(path, "/api/v1")
			endpoint := method + " " + documentedPath
			if previous, exists := registered[endpoint]; exists {
				t.Errorf("duplicate registered endpoint %s (roles %s and %s)", endpoint, previous, minimumRole)
				continue
			}
			registered[endpoint] = minimumRole
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk management routes: %v", err)
	}

	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate management contract test source")
	}
	documentationPath := filepath.Join(filepath.Dir(sourceFile), "..", "..", "docs", "API_SPECIFICATION.md")
	documentation, err := os.ReadFile(documentationPath)
	if err != nil {
		t.Fatalf("read Management API reference at %s: %v", documentationPath, err)
	}

	documented, err := parseDocumentedManagementEndpoints(string(documentation))
	if err != nil {
		t.Fatalf("parse Management API endpoint inventory: %v", err)
	}

	var missing, extra, roleMismatches []string
	for endpoint, minimumRole := range registered {
		documentedRole, exists := documented[endpoint]
		if !exists {
			missing = append(missing, endpoint)
			continue
		}
		if documentedRole != minimumRole {
			roleMismatches = append(roleMismatches, endpoint+" (runtime="+minimumRole+", docs="+documentedRole+")")
		}
	}
	for endpoint := range documented {
		if _, exists := registered[endpoint]; !exists {
			extra = append(extra, endpoint)
		}
	}

	for _, values := range [][]string{missing, extra, roleMismatches} {
		sort.Strings(values)
	}
	if len(missing) > 0 || len(extra) > 0 || len(roleMismatches) > 0 {
		t.Errorf(
			"Management API documentation is out of sync with registered routes:\nmissing from docs: %s\nnot registered: %s\nminimum-role mismatches: %s",
			formatContractDiff(missing),
			formatContractDiff(extra),
			formatContractDiff(roleMismatches),
		)
	}
}

func parseDocumentedManagementEndpoints(document string) (map[string]string, error) {
	endpoints := make(map[string]string)
	for lineNumber, line := range strings.Split(document, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "|") {
			continue
		}

		cells := strings.Split(trimmed, "|")
		if len(cells) < 5 {
			continue
		}

		method := strings.TrimSpace(cells[1])
		if method != "GET" && method != "POST" && method != "PUT" && method != "PATCH" && method != "DELETE" {
			continue
		}

		pathCell := strings.TrimSpace(cells[2])
		if len(pathCell) < 2 || pathCell[0] != '`' || pathCell[len(pathCell)-1] != '`' {
			continue
		}
		path := strings.Trim(pathCell, "`")
		if !strings.HasPrefix(path, "/") {
			continue
		}

		minimumRole := strings.TrimSpace(cells[3])
		if minimumRole != managementRoleViewer && minimumRole != managementRoleOperator && minimumRole != managementRoleAdmin {
			return nil, fmt.Errorf("line %d: invalid minimum role %q for %s %s", lineNumber+1, minimumRole, method, path)
		}

		endpoint := method + " " + path
		if _, exists := endpoints[endpoint]; exists {
			return nil, fmt.Errorf("line %d: duplicate endpoint %s", lineNumber+1, endpoint)
		}
		endpoints[endpoint] = minimumRole
	}
	return endpoints, nil
}

func formatContractDiff(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ", ")
}

func TestParseDocumentedManagementEndpointsRejectsInvalidInventory(t *testing.T) {
	tests := []struct {
		name       string
		document   string
		wantError  bool
	}{
		{
			name: "duplicate endpoint",
			document: "| GET | `/gateway/status` | viewer | Status |\n" +
				"| GET | `/gateway/status` | viewer | Duplicate |\n",
			wantError: true,
		},
		{
			name: "unknown role",
			document: "| POST | `/routes` | maintainer | Create route |\n",
			wantError: true,
		},
		{
			name: "valid endpoint",
			document: "| GET | `/gateway/status` | viewer | Status |\n",
			wantError: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := parseDocumentedManagementEndpoints(test.document)
			if test.wantError && err == nil {
				t.Fatal("expected invalid endpoint inventory to be rejected")
			}
			if !test.wantError && err != nil {
				t.Fatalf("expected valid endpoint inventory, got error: %v", err)
			}
		})
	}
}
