package authcontext

import (
	"context"
	"reflect"
	"testing"
)

func TestIdentityContextFromPrincipalNormalizesTenantAndScopes(t *testing.T) {
	identity := IdentityContextFromPrincipal(Principal{
		Source:   "oidc_jwt",
		Subject:  "user-123",
		ClientID: "orders-ui",
		Issuer:   "https://iam.example.com/realms/prod",
		Roles:    []string{"admin"},
		Groups:   []string{"ops"},
		Scopes:   []string{"orders.read"},
		Custom: map[string]string{
			"tenant": "jahsy",
			"email":  "user@example.com",
		},
	})

	if identity.Subject != "user-123" || identity.AuthenticationMethod != "oidc_jwt" || identity.Tenant != "jahsy" {
		t.Fatalf("unexpected identity context: %+v", identity)
	}
	if !reflect.DeepEqual(identity.Scopes, []string{"orders.read"}) {
		t.Fatalf("expected scopes to be preserved, got %+v", identity)
	}
	if identity.Attributes["email"] != "user@example.com" {
		t.Fatalf("expected custom attribute propagation, got %+v", identity)
	}
}

func TestIdentityContextFromContextReturnsFalseWhenMissing(t *testing.T) {
	if identity, ok := IdentityContextFromContext(context.Background()); ok {
		t.Fatalf("expected no identity, got %+v", identity)
	}
}
