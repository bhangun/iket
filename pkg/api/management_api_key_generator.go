package api

import (
	"crypto/rand"
	"encoding/base64"
	"strings"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

const (
	defaultAPIKeyPrefix = "iket_live_"
	defaultAPIKeyBytes  = 32
)

type APIKeyGenerator interface {
	GenerateAPIKey() (string, error)
}

// CryptoRandAPIKeyGenerator is the community default API key issuer. It avoids
// shelling out to openssl and keeps the implementation swappable for enterprise
// KMS/HSM providers.
type CryptoRandAPIKeyGenerator struct {
	Prefix string
	Bytes  int
}

func (g CryptoRandAPIKeyGenerator) GenerateAPIKey() (string, error) {
	size := g.Bytes
	if size <= 0 {
		size = defaultAPIKeyBytes
	}
	prefix := strings.TrimSpace(g.Prefix)
	if prefix == "" {
		prefix = defaultAPIKeyPrefix
	}

	secret := make([]byte, size)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(secret), nil
}

func (api *ManagementAPI) clientAPIKeyGenerator() APIKeyGenerator {
	if api != nil && api.apiKeyGenerator != nil {
		return api.apiKeyGenerator
	}
	return CryptoRandAPIKeyGenerator{}
}

type clientAPIKeyIssue struct {
	Plaintext   string
	Generated   bool
	Fingerprint string
}

func (issue clientAPIKeyIssue) responseFields() map[string]interface{} {
	fields := map[string]interface{}{
		"generated_key":   issue.Generated,
		"key_fingerprint": issue.Fingerprint,
	}
	if issue.Generated {
		fields["api_key"] = issue.Plaintext
		fields["one_time_secret"] = true
	}
	return fields
}

func (api *ManagementAPI) prepareClientAPIKey(client *managementClientRequest) (clientAPIKeyIssue, error) {
	if client == nil {
		return clientAPIKeyIssue{}, coreerrors.New(coreerrors.CodeClientInvalid, "Invalid client data")
	}

	issue, err := api.issueClientAPIKey(client.Key, client.GenerateKey)
	if err != nil {
		return clientAPIKeyIssue{}, err
	}
	client.Key = issue.Plaintext
	client.GenerateKey = issue.Generated
	return issue, nil
}

func (api *ManagementAPI) prepareRotatedClientAPIKey(req managementClientRotateRequest) (clientAPIKeyIssue, error) {
	return api.issueClientAPIKey(req.Key, req.GenerateKey)
}

func (api *ManagementAPI) issueClientAPIKey(key string, generate bool) (clientAPIKeyIssue, error) {
	key = strings.TrimSpace(key)
	if key != "" && generate {
		return clientAPIKeyIssue{}, coreerrors.New(coreerrors.CodeClientInvalid, "key cannot be provided when generate_key is true")
	}
	if key != "" {
		return newClientAPIKeyIssue(key, false), nil
	}

	generatedKey, err := api.clientAPIKeyGenerator().GenerateAPIKey()
	if err != nil {
		return clientAPIKeyIssue{}, coreerrors.New(coreerrors.CodePluginError, "Failed to generate API key").WithError(err)
	}
	generatedKey = strings.TrimSpace(generatedKey)
	if generatedKey == "" {
		return clientAPIKeyIssue{}, coreerrors.New(coreerrors.CodePluginError, "API key generator returned an empty key")
	}
	return newClientAPIKeyIssue(generatedKey, true), nil
}

func newClientAPIKeyIssue(key string, generated bool) clientAPIKeyIssue {
	key = strings.TrimSpace(key)
	return clientAPIKeyIssue{
		Plaintext:   key,
		Generated:   generated,
		Fingerprint: apiKeyFingerprint(key),
	}
}
