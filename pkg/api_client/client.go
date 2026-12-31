package api_client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultTimeout = 30 * time.Second
	statusPath     = "/api/v1/gateway/status"
)

// APIClient is kept as an alias for callers that followed the original docs.
type APIClient = Client

// Client is a small management API SDK client that handles mTLS and optional
// Iket instance identity verification.
type Client struct {
	BaseURL                   string
	HTTPClient                *http.Client
	ExpectedInstanceID        string
	ExpectedServerFingerprint string
	caFile                    string
	basicAuthUsername         string
	basicAuthPassword         string
}

// Options configures a management API client.
type Options struct {
	BaseURL                   string
	SkipVerify                bool
	CAFile                    string
	CertFile                  string
	KeyFile                   string
	ExpectedInstanceID        string
	ExpectedServerFingerprint string
	BasicAuthUsername         string
	BasicAuthPassword         string
	Timeout                   time.Duration
	HTTPClient                *http.Client
}

// GatewayStatus is the stable subset of /api/v1/gateway/status useful to SDK callers.
type GatewayStatus struct {
	Status            string    `json:"status"`
	InstanceID        string    `json:"instance_id,omitempty"`
	Uptime            string    `json:"uptime,omitempty"`
	Version           string    `json:"version,omitempty"`
	StartTime         time.Time `json:"start_time,omitempty"`
	ConfigLoaded      bool      `json:"config_loaded,omitempty"`
	LastReload        time.Time `json:"last_reload,omitempty"`
	ActiveConnections int       `json:"active_connections,omitempty"`
	TotalRequests     int64     `json:"total_requests,omitempty"`
	ErrorCount        int       `json:"error_count,omitempty"`
}

// NewAPIClient preserves the documented constructor while using the safer SDK implementation.
func NewAPIClient(baseURL string, skipVerify bool, caFile, certFile, keyFile string) (*Client, error) {
	return New(Options{
		BaseURL:    baseURL,
		SkipVerify: skipVerify,
		CAFile:     caFile,
		CertFile:   certFile,
		KeyFile:    keyFile,
	})
}

// New creates a management API client.
func New(opts Options) (*Client, error) {
	baseURL, err := normalizeBaseURL(opts.BaseURL)
	if err != nil {
		return nil, err
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient, err = newHTTPClient(opts)
		if err != nil {
			return nil, err
		}
	}

	return &Client{
		BaseURL:                   baseURL,
		HTTPClient:                httpClient,
		ExpectedInstanceID:        strings.TrimSpace(opts.ExpectedInstanceID),
		ExpectedServerFingerprint: normalizeFingerprint(opts.ExpectedServerFingerprint),
		caFile:                    expandPath(opts.CAFile),
		basicAuthUsername:         strings.TrimSpace(opts.BasicAuthUsername),
		basicAuthPassword:         opts.BasicAuthPassword,
	}, nil
}

// SetBasicAuth configures HTTP Basic Auth credentials for subsequent requests.
func (c *Client) SetBasicAuth(username, password string) {
	c.basicAuthUsername = strings.TrimSpace(username)
	c.basicAuthPassword = password
}

func newHTTPClient(opts Options) (*http.Client, error) {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: opts.SkipVerify,
	}

	caFile := expandPath(opts.CAFile)
	if caFile != "" {
		caCert, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("parse CA certificate: no PEM certificate found")
		}
		tlsConfig.RootCAs = caPool
	}

	certFile := expandPath(opts.CertFile)
	keyFile := expandPath(opts.KeyFile)
	if (certFile == "") != (keyFile == "") {
		return nil, fmt.Errorf("client certificate and key must be provided together")
	}
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("load client key pair: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		Timeout:   timeout,
	}, nil
}

// Do sends a JSON request and returns the response body for 2xx/3xx responses.
func (c *Client) Do(method, path string, body any) ([]byte, error) {
	return c.DoContext(context.Background(), method, path, body)
}

// DoContext sends a JSON request with a context.
func (c *Client) DoContext(ctx context.Context, method, path string, body any) ([]byte, error) {
	resp, err := c.DoRawContext(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		return nil, managementAPIError(resp.StatusCode, respBody)
	}
	return respBody, nil
}

// DoRaw sends a JSON request and returns the raw response.
func (c *Client) DoRaw(method, path string, body any) (*http.Response, error) {
	return c.DoRawContext(context.Background(), method, path, body)
}

// DoRawContext sends a JSON request with a context and returns the raw response.
func (c *Client) DoRawContext(ctx context.Context, method, path string, body any) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		jsonBody, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewBuffer(jsonBody)
	}

	reqURL, err := c.resolveURL(path)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.basicAuthUsername != "" {
		req.SetBasicAuth(c.basicAuthUsername, c.basicAuthPassword)
	}
	req.Header.Set("Accept", "application/json")
	return c.HTTPClient.Do(req)
}

// OpenStream opens a streaming GET response. The caller owns the response body.
func (c *Client) OpenStream(path string) (*http.Response, error) {
	return c.OpenStreamContext(context.Background(), path)
}

// OpenStreamContext opens a streaming GET response with a context.
func (c *Client) OpenStreamContext(ctx context.Context, path string) (*http.Response, error) {
	resp, err := c.DoRawContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= http.StatusBadRequest {
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(resp.Body)
		return nil, managementAPIError(resp.StatusCode, respBody)
	}
	return resp, nil
}

// GatewayStatus fetches the current gateway status.
func (c *Client) GatewayStatus(ctx context.Context) (GatewayStatus, error) {
	body, err := c.DoContext(ctx, http.MethodGet, statusPath, nil)
	if err != nil {
		return GatewayStatus{}, err
	}
	var status GatewayStatus
	if err := json.Unmarshal(body, &status); err != nil {
		return GatewayStatus{}, fmt.Errorf("parse gateway status: %w", err)
	}
	return status, nil
}

// VerifyIdentity checks the local CA fingerprint and live gateway instance id
// when expected metadata is configured.
func (c *Client) VerifyIdentity(ctx context.Context) error {
	if expected := normalizeFingerprint(c.ExpectedServerFingerprint); expected != "" {
		if strings.TrimSpace(c.caFile) == "" {
			return fmt.Errorf("server fingerprint verification requires a CA file")
		}
		actual, err := caFileFingerprint(c.caFile)
		if err != nil {
			return err
		}
		if actual != expected {
			return fmt.Errorf("server fingerprint mismatch for CA file %s: expected %s, got %s", c.caFile, expected, actual)
		}
	}

	expectedInstance := strings.TrimSpace(c.ExpectedInstanceID)
	if expectedInstance == "" {
		return nil
	}

	status, err := c.GatewayStatus(ctx)
	if err != nil {
		return err
	}
	actualInstance := strings.TrimSpace(status.InstanceID)
	if actualInstance == "" {
		return fmt.Errorf("gateway status did not include instance_id; expected %s", expectedInstance)
	}
	if actualInstance != expectedInstance {
		return fmt.Errorf("gateway instance_id mismatch: expected %s, got %s", expectedInstance, actualInstance)
	}
	return nil
}

func (c *Client) resolveURL(path string) (string, error) {
	if strings.TrimSpace(c.BaseURL) == "" {
		return "", fmt.Errorf("base URL is required")
	}
	if parsed, err := url.Parse(path); err == nil && parsed.IsAbs() {
		return path, nil
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return strings.TrimRight(c.BaseURL, "/") + path, nil
}

func normalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("base URL is required")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid base URL %q: %w", raw, err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("base URL must include scheme and host")
	}
	return strings.TrimRight(raw, "/"), nil
}

func caFileFingerprint(path string) (string, error) {
	data, err := os.ReadFile(expandPath(path))
	if err != nil {
		return "", fmt.Errorf("read CA file for fingerprint check: %w", err)
	}
	fingerprint := certificatePEMFingerprint(string(data))
	if fingerprint == "" {
		return "", fmt.Errorf("compute server fingerprint from CA file %s: no PEM certificate found", path)
	}
	return fingerprint, nil
}

// CertificatePEMFingerprint returns a sha256 fingerprint for the first
// certificate PEM block, or an empty string when the PEM cannot be parsed.
func CertificatePEMFingerprint(pemData string) string {
	return certificatePEMFingerprint(pemData)
}

func certificatePEMFingerprint(pemData string) string {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NormalizeServerFingerprint normalizes server fingerprint metadata into the
// sha256:<digest> form used by Iket contexts and enrollment bundles.
func NormalizeServerFingerprint(value string) string {
	return normalizeFingerprint(value)
}

func normalizeFingerprint(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return ""
	}
	value = strings.ReplaceAll(value, " ", "")
	value = strings.ReplaceAll(value, ":", "")
	value = strings.TrimPrefix(value, "sha256")
	value = strings.TrimLeft(value, ":")
	if value == "" {
		return ""
	}
	return "sha256:" + value
}

func expandPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if path == "~" {
				return home
			}
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
