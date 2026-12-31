package gateway

import (
	"testing"

	"github.com/bhangun/iket/pkg/config"
	ldap "github.com/go-ldap/ldap/v3"
)

func TestRenderLDAPFilterTemplateEscapesUserInput(t *testing.T) {
	got := renderLDAPFilterTemplate("(&(uid={{username}})(member={{dn}}))", "ali*(admin)", "cn=Ali Admin,ou=Users,dc=example,dc=com")
	want := "(&(uid=ali\\2a\\28admin\\29)(member=cn=Ali Admin,ou=Users,dc=example,dc=com))"
	if got != want {
		t.Fatalf("expected escaped filter %q, got %q", want, got)
	}
}

func TestRenderLDAPDNTemplateEscapesUserInput(t *testing.T) {
	got := renderLDAPDNTemplate("uid={{username}},ou=People,dc=example,dc=com", "ali,admin")
	want := "uid=ali\\,admin,ou=People,dc=example,dc=com"
	if got != want {
		t.Fatalf("expected escaped DN %q, got %q", want, got)
	}
}

func TestLDAPPrincipalFromEntryMapsAttributesAndGroups(t *testing.T) {
	provider := config.IdentityProviderConfig{
		URL:                "ldaps://ldap.example.com:636",
		SubjectAttribute:   "sAMAccountName",
		UsernameAttribute:  "sAMAccountName",
		EmailAttribute:     "mail",
		GroupsAttribute:    "memberOf",
		RolesAttribute:     "businessCategory",
		GroupNameAttribute: "cn",
		Attributes:         []string{"departmentNumber"},
	}
	entry := &ldap.Entry{
		DN: "cn=Ali Admin,ou=People,dc=example,dc=com",
		Attributes: []*ldap.EntryAttribute{
			{Name: "sAMAccountName", Values: []string{"ali"}},
			{Name: "mail", Values: []string{"ali@example.com"}},
			{Name: "memberOf", Values: []string{"cn=operators,ou=Groups,dc=example,dc=com"}},
			{Name: "businessCategory", Values: []string{"orders.admin"}},
			{Name: "departmentNumber", Values: []string{"platform"}},
		},
	}

	principal := ldapPrincipalFromEntry("directory", provider, "ali", entry.DN, entry, []string{"support"})

	if principal.Source != principalSourceLDAP || principal.Subject != "ali" || principal.Username != "ali" {
		t.Fatalf("unexpected principal identity: %+v", principal)
	}
	if principal.Email != "ali@example.com" {
		t.Fatalf("expected email to be mapped, got %q", principal.Email)
	}
	if !containsFolded(principal.Groups, "support") || !containsFolded(principal.Groups, "operators") {
		t.Fatalf("expected LDAP groups to include support and operators, got %#v", principal.Groups)
	}
	if !containsFolded(principal.Roles, "orders.admin") {
		t.Fatalf("expected LDAP role from configured role attribute, got %#v", principal.Roles)
	}
	if principal.Custom["provider"] != "directory" || principal.Custom["ldap_dn"] != entry.DN {
		t.Fatalf("expected provider and ldap_dn custom attributes, got %#v", principal.Custom)
	}
	if principal.Custom["departmentNumber"] != "platform" {
		t.Fatalf("expected configured LDAP attribute in custom attributes, got %#v", principal.Custom)
	}
}

func TestRouteAuthStrategyMatchesLDAPPrincipal(t *testing.T) {
	cfg := &config.Config{
		Identity: config.IdentityConfig{
			Providers: map[string]config.IdentityProviderConfig{
				"directory": {
					Type: config.IdentityProviderTypeLDAP,
					URL:  "ldap://ldap.example.com:389",
				},
			},
		},
	}
	strategy := config.AuthStrategyConfig{Type: config.AuthStrategyTypeLDAPBind, Provider: "directory"}
	principal := ldapPrincipalFromEntry("directory", config.IdentityProviderConfig{URL: "ldap://ldap.example.com:389"}, "ali", "uid=ali,dc=example,dc=com", nil, nil)

	if !routeAuthStrategyMatches(cfg, strategy, principal) {
		t.Fatalf("expected ldap_bind strategy to match ldap principal")
	}
	principal.Source = principalSourceJWT
	if routeAuthStrategyMatches(cfg, strategy, principal) {
		t.Fatalf("expected ldap_bind strategy to reject non-LDAP principal")
	}
}
