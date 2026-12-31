package gateway

import (
	"testing"

	"github.com/bhangun/iket/pkg/core/authcontext"
)

func TestRouteAuthPluginRuntimeDescribesBuiltInLegacyPlugins(t *testing.T) {
	tests := []struct {
		authPlugin        string
		principalSource   string
		jwtSampleSource   string
		opaqueSample      string
		matchingSource    string
		nonMatchingSource string
	}{
		{authPlugin: "jwt", principalSource: principalSourceJWT, jwtSampleSource: principalSourceJWT, opaqueSample: principalSourceJWT, matchingSource: principalSourceJWT, nonMatchingSource: principalSourceOAuth2},
		{authPlugin: "oauth2", principalSource: principalSourceOAuth2, jwtSampleSource: principalSourceOAuth2, opaqueSample: principalSourceOAuth2, matchingSource: principalSourceOAuth2, nonMatchingSource: principalSourceJWT},
		{authPlugin: "apikey", principalSource: principalSourceAPIKey, jwtSampleSource: principalSourceAPIKey, matchingSource: principalSourceAPIKey, nonMatchingSource: principalSourceJWT},
		{authPlugin: "api_key", principalSource: principalSourceAPIKey, jwtSampleSource: principalSourceAPIKey, matchingSource: principalSourceAPIKey, nonMatchingSource: principalSourceJWT},
		{authPlugin: "mtls", principalSource: principalSourceMTLS, jwtSampleSource: principalSourceMTLS, matchingSource: principalSourceMTLS, nonMatchingSource: principalSourceJWT},
		{authPlugin: "basic_auth", principalSource: principalSourceBasicAuth, matchingSource: principalSourceAdminBasicAuth, nonMatchingSource: principalSourceJWT},
		{authPlugin: "basic", principalSource: principalSourceBasicAuth, matchingSource: principalSourceClientCredentials, nonMatchingSource: principalSourceJWT},
	}

	for _, tt := range tests {
		runtime, ok := routeAuthPluginRuntimeFor(tt.authPlugin)
		if !ok {
			t.Fatalf("expected runtime descriptor for auth plugin %s", tt.authPlugin)
		}
		if !containsExact(runtime.PrincipalSources, tt.principalSource) {
			t.Fatalf("expected %s to support principal source %q, got %+v", tt.authPlugin, tt.principalSource, runtime.PrincipalSources)
		}
		if source, ok := routeAuthPluginJWTBearerSampleSource(tt.authPlugin); source != tt.jwtSampleSource || ok != (tt.jwtSampleSource != "") {
			t.Fatalf("%s: expected jwt sample source=%q ok=%v, got source=%q ok=%v", tt.authPlugin, tt.jwtSampleSource, tt.jwtSampleSource != "", source, ok)
		}
		if source, ok := routeAuthPluginOpaqueBearerSampleSource(tt.authPlugin); source != tt.opaqueSample || ok != (tt.opaqueSample != "") {
			t.Fatalf("%s: expected opaque sample source=%q ok=%v, got source=%q ok=%v", tt.authPlugin, tt.opaqueSample, tt.opaqueSample != "", source, ok)
		}
		if matched, known := routeAuthPluginPrincipalMatches(tt.authPlugin, authcontext.Principal{Source: tt.matchingSource}); !known || !matched {
			t.Fatalf("%s: expected source %q to match, got matched=%v known=%v", tt.authPlugin, tt.matchingSource, matched, known)
		}
		if matched, known := routeAuthPluginPrincipalMatches(tt.authPlugin, authcontext.Principal{Source: tt.nonMatchingSource}); !known || matched {
			t.Fatalf("%s: expected source %q to be rejected, got matched=%v known=%v", tt.authPlugin, tt.nonMatchingSource, matched, known)
		}
	}
}

func TestRouteAuthPluginRuntimeRejectsUnknownPlugin(t *testing.T) {
	if _, ok := routeAuthPluginRuntimeFor("custom-enterprise-plugin"); ok {
		t.Fatalf("expected custom plugin runtime to be unknown")
	}
	if source, ok := routeAuthPluginJWTBearerSampleSource("custom-enterprise-plugin"); ok || source != "" {
		t.Fatalf("expected custom plugin to have no jwt sample source, got source=%q ok=%v", source, ok)
	}
	if source, ok := routeAuthPluginOpaqueBearerSampleSource("custom-enterprise-plugin"); ok || source != "" {
		t.Fatalf("expected custom plugin to have no opaque sample source, got source=%q ok=%v", source, ok)
	}
	if matched, known := routeAuthPluginPrincipalMatches("custom-enterprise-plugin", authcontext.Principal{Source: principalSourceJWT}); known || matched {
		t.Fatalf("expected custom plugin principal match to be unknown, got matched=%v known=%v", matched, known)
	}
}

func containsExact(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
