package main

import "strings"

// applyGeneratedAuthConfig writes the selected authentication mode into the
// generated security and plugin configuration. It intentionally preserves the
// existing YAML keys and mode-specific serialization contract.
func applyGeneratedAuthConfig(cfg map[string]interface{}, answers dockerWizardAnswers) {
	security := ensureMap(cfg, "security")
	plugins := ensureMap(cfg, "plugins")
	for key := range plugins {
		delete(plugins, key)
	}

	if answers.AuthMode == "apikey" {
		plugins["apikey"] = map[string]interface{}{
			"enabled":     true,
			"header_name": answers.APIKeyHeaderName,
			"query_param": "api_key",
			"clients": []map[string]interface{}{{
				"id":     answers.APIKeyClientID,
				"name":   answers.APIKeyClientName,
				"key":    answers.APIKeyClientKey,
				"group":  answers.APIKeyClientGroup,
				"scopes": answers.APIKeyScopes,
			}},
		}
	} else if answers.AuthMode == "jwt" {
		algorithms := []string{answers.JWTAlgorithm}
		plugins["jwt"] = map[string]interface{}{
			"enabled":    true,
			"algorithms": algorithms,
		}
		if strings.EqualFold(strings.TrimSpace(answers.JWTAlgorithm), "HS256") {
			plugins["jwt"].(map[string]interface{})["secret"] = answers.JWTSecret
		} else {
			plugins["jwt"].(map[string]interface{})["public_key_file"] = answers.JWTPublicKeyFile
		}
		security["jwt"] = map[string]interface{}{
			"enabled":    true,
			"algorithms": algorithms,
			"required":   false,
		}
		if strings.EqualFold(strings.TrimSpace(answers.JWTAlgorithm), "HS256") {
			security["jwt"].(map[string]interface{})["secret"] = answers.JWTSecret
		} else {
			security["jwt"].(map[string]interface{})["publicKeyFile"] = answers.JWTPublicKeyFile
		}
	} else if answers.AuthMode == "oauth2" {
		plugins["oauth2"] = map[string]interface{}{
			"enabled":        true,
			"introspect_url": answers.OAuth2IntrospectURL,
			"client_id":      answers.OAuth2ClientID,
			"client_secret":  answers.OAuth2ClientSecret,
		}
	}
}
