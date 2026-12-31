package main

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

func buildGeneratedDockerConfigYAML(answers dockerWizardAnswers) (string, error) {
	quotedAdminPassword, err := quoteScaffoldYAMLString(answers.AdminPassword)
	if err != nil {
		return "", fmt.Errorf("encode admin password for YAML: %w", err)
	}
	configText := fmt.Sprintf(prebuiltConfigTemplate, quotedAdminPassword)
	var cfg map[string]interface{}
	if err := yaml.Unmarshal([]byte(configText), &cfg); err != nil {
		return "", err
	}

	security := ensureMap(cfg, "security")
	tls := ensureMap(security, "tls")
	tls["serverNames"] = answers.ServerNames
	tls["serverIPs"] = answers.ServerIPs

	if answers.EnableBasicAuth {
		security["enableBasicAuth"] = true
		security["basicAuthUsers"] = map[string]interface{}{"admin": answers.AdminPassword}
	} else {
		security["enableBasicAuth"] = false
		security["basicAuthUsers"] = map[string]interface{}{}
	}

	applyGeneratedAuthConfig(cfg, answers)

	applyGovernancePreset(ensureMap(security, "mutationPolicy"), answers.GovernancePreset)

	bytes, err := yaml.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

func ensureMap(root map[string]interface{}, key string) map[string]interface{} {
	if value, ok := root[key].(map[string]interface{}); ok {
		return value
	}
	next := map[string]interface{}{}
	root[key] = next
	return next
}
