package gateway

import (
	"strings"

	"github.com/bhangun/iket/pkg/core/authcontext"
)

type routeAuthPluginRuntime struct {
	PrincipalSources         []string
	JWTBearerSampleSource    string
	OpaqueBearerSampleSource string
}

type routeAuthPluginRuntimeDefinition struct {
	Names   []string
	Runtime routeAuthPluginRuntime
}

func routeAuthPluginRuntimeDefinitions() []routeAuthPluginRuntimeDefinition {
	return []routeAuthPluginRuntimeDefinition{
		{
			Names: []string{"jwt"},
			Runtime: routeAuthPluginRuntime{
				PrincipalSources:         []string{principalSourceJWT},
				JWTBearerSampleSource:    principalSourceJWT,
				OpaqueBearerSampleSource: principalSourceJWT,
			},
		},
		{
			Names: []string{"oauth2"},
			Runtime: routeAuthPluginRuntime{
				PrincipalSources:         []string{principalSourceOAuth2},
				JWTBearerSampleSource:    principalSourceOAuth2,
				OpaqueBearerSampleSource: principalSourceOAuth2,
			},
		},
		{
			Names: []string{"apikey", "api_key"},
			Runtime: routeAuthPluginRuntime{
				PrincipalSources:      []string{principalSourceAPIKey},
				JWTBearerSampleSource: principalSourceAPIKey,
			},
		},
		{
			Names: []string{"mtls"},
			Runtime: routeAuthPluginRuntime{
				PrincipalSources:      []string{principalSourceMTLS},
				JWTBearerSampleSource: principalSourceMTLS,
			},
		},
		{
			Names: []string{"basic_auth", "basic"},
			Runtime: routeAuthPluginRuntime{
				PrincipalSources: []string{
					principalSourceBasicAuth,
					principalSourceAdminBasicAuth,
					principalSourceClientCredentials,
				},
			},
		},
	}
}

func routeAuthPluginRuntimeFor(authPlugin string) (routeAuthPluginRuntime, bool) {
	authPlugin = strings.ToLower(strings.TrimSpace(authPlugin))
	for _, definition := range routeAuthPluginRuntimeDefinitions() {
		for _, name := range definition.Names {
			if name == authPlugin {
				return definition.Runtime, true
			}
		}
	}
	return routeAuthPluginRuntime{}, false
}

func routeAuthPluginJWTBearerSampleSource(authPlugin string) (string, bool) {
	runtime, ok := routeAuthPluginRuntimeFor(authPlugin)
	if !ok || strings.TrimSpace(runtime.JWTBearerSampleSource) == "" {
		return "", false
	}
	return runtime.JWTBearerSampleSource, true
}

func routeAuthPluginOpaqueBearerSampleSource(authPlugin string) (string, bool) {
	runtime, ok := routeAuthPluginRuntimeFor(authPlugin)
	if !ok || strings.TrimSpace(runtime.OpaqueBearerSampleSource) == "" {
		return "", false
	}
	return runtime.OpaqueBearerSampleSource, true
}

func routeAuthPluginPrincipalMatches(authPlugin string, principal authcontext.Principal) (bool, bool) {
	runtime, ok := routeAuthPluginRuntimeFor(authPlugin)
	if !ok {
		return false, false
	}
	for _, source := range runtime.PrincipalSources {
		if principal.Source == source {
			return true, true
		}
	}
	return false, true
}
