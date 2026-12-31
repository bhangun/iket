package main

import (
	"context"
	"strings"

	"github.com/bhangun/iket/pkg/api_client"
)

type APIClient = api_client.Client

type basicAuthEnvStatus = api_client.BasicAuthEnvStatus

func NewAPIClient(baseURL string, skipVerify bool, caFile, certFile, keyFile string) (*APIClient, error) {
	return api_client.NewAPIClient(baseURL, skipVerify, caFile, certFile, keyFile)
}

func NewAPIClientForContext(ctx Context) (*APIClient, error) {
	return NewAPIClientForNamedContext("", ctx)
}

func NewAPIClientForNamedContext(name string, ctx Context) (*APIClient, error) {
	basicAuthUser, basicAuthPassword, err := basicAuthCredentialsFromEnv(name)
	if err != nil {
		return nil, err
	}
	return api_client.New(api_client.Options{
		BaseURL:                   ctx.ServerURL,
		SkipVerify:                ctx.SkipVerify,
		CAFile:                    ctx.CAFile,
		CertFile:                  ctx.CertFile,
		KeyFile:                   ctx.KeyFile,
		ExpectedInstanceID:        ctx.InstanceID,
		ExpectedServerFingerprint: ctx.ServerFingerprint,
		BasicAuthUsername:         basicAuthUser,
		BasicAuthPassword:         basicAuthPassword,
	})
}

func verifyAPIClientContextIdentity(ctx Context, client *APIClient) error {
	if client == nil {
		return nil
	}
	if strings.TrimSpace(ctx.InstanceID) == "" && strings.TrimSpace(ctx.ServerFingerprint) == "" {
		return nil
	}
	return client.VerifyIdentity(context.Background())
}

func basicAuthCredentialsFromEnv(contextName string) (string, string, error) {
	credentials, _, err := api_client.BasicAuthCredentialsFromEnv(contextName)
	return credentials.Username, credentials.Password, err
}

func basicAuthEnvStatusFromEnv(contextName string) (basicAuthEnvStatus, error) {
	return api_client.BasicAuthEnvStatusFromEnv(contextName)
}

func basicAuthEnvStatusLine(contextName string) (string, error) {
	return api_client.BasicAuthEnvStatusLine(contextName)
}

func basicAuthEnvKeys(contextName string) basicAuthEnvStatus {
	return api_client.BasicAuthEnvKeys(contextName)
}

func contextEnvSuffix(name string) string {
	return api_client.BasicAuthEnvSuffix(name)
}
