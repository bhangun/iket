package api_client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

const (
	enrollmentTokensPath              = "/api/v1/enrollment/tokens"
	enrollmentRedeemPath              = "/api/v1/enroll"
	maxEnrollmentTokenBundleFileBytes = int64(1 << 20)
	maxEnrollmentTokenComponentLength = 128
)

// CreateEnrollmentTokenRequest describes a short-lived enrollment token request.
type CreateEnrollmentTokenRequest struct {
	Name       string `json:"name,omitempty"`
	TTLMinutes int    `json:"ttl_minutes,omitempty"`
	ServerURL  string `json:"server_url,omitempty"`
	EnrollURL  string `json:"enroll_url,omitempty"`
	ClientCN   string `json:"client_cn,omitempty"`
}

// EnrollmentTokenBundle is the one-time token bundle returned to new admins.
type EnrollmentTokenBundle struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Token             string    `json:"token"`
	ExpiresAt         time.Time `json:"expires_at"`
	ServerURL         string    `json:"server_url"`
	EnrollURL         string    `json:"enroll_url"`
	ClientCN          string    `json:"client_cn"`
	CAPEM             string    `json:"ca_pem"`
	InstanceID        string    `json:"instance_id"`
	ServerFingerprint string    `json:"server_fingerprint"`
}

// InferEnrollmentURL derives the default enrollment endpoint from a management
// server URL. Iket exposes enrollment on port 9443 by convention.
func InferEnrollmentURL(serverURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil || parsed.Host == "" {
		return "https://localhost:9443" + enrollmentRedeemPath
	}
	host := parsed.Hostname()
	if host == "" {
		host = "localhost"
	}
	return "https://" + net.JoinHostPort(host, "9443") + enrollmentRedeemPath
}

func completeEnrollmentTokenBundleURLs(bundle EnrollmentTokenBundle, serverURLOverride string, enrollURLOverride string) EnrollmentTokenBundle {
	if serverURL := strings.TrimSpace(serverURLOverride); serverURL != "" {
		bundle.ServerURL = serverURL
	}
	if enrollURL := strings.TrimSpace(enrollURLOverride); enrollURL != "" {
		bundle.EnrollURL = enrollURL
	} else if strings.TrimSpace(bundle.EnrollURL) == "" && strings.TrimSpace(bundle.ServerURL) != "" {
		bundle.EnrollURL = InferEnrollmentURL(bundle.ServerURL)
	}
	bundle.ServerURL = strings.TrimSpace(bundle.ServerURL)
	bundle.EnrollURL = strings.TrimSpace(bundle.EnrollURL)
	return bundle
}

// ParseEnrollmentTokenBundle accepts either the wrapped management API response
// or the direct token bundle object used by bootstrap tooling.
func ParseEnrollmentTokenBundle(data []byte) (EnrollmentTokenBundle, error) {
	raw := strings.TrimSpace(string(data))
	if raw == "" {
		return EnrollmentTokenBundle{}, fmt.Errorf("enrollment token bundle is empty")
	}

	var wrapper struct {
		Success *bool           `json:"success"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
		Error   struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(raw), &wrapper); err != nil {
		return EnrollmentTokenBundle{}, fmt.Errorf("parse enrollment token bundle: %w", err)
	}
	if wrapper.Success != nil && !*wrapper.Success {
		message := firstNonEmpty(wrapper.Error.Message, wrapper.Message, "response was not successful")
		return EnrollmentTokenBundle{}, fmt.Errorf("enrollment token bundle response was not successful: %s", message)
	}
	if len(wrapper.Data) > 0 && strings.TrimSpace(string(wrapper.Data)) != "null" {
		var bundle EnrollmentTokenBundle
		if err := json.Unmarshal(wrapper.Data, &bundle); err != nil {
			return EnrollmentTokenBundle{}, fmt.Errorf("parse enrollment token bundle data: %w", err)
		}
		return validateEnrollmentTokenBundle(bundle)
	}

	var bundle EnrollmentTokenBundle
	if err := json.Unmarshal([]byte(raw), &bundle); err != nil {
		return EnrollmentTokenBundle{}, fmt.Errorf("parse enrollment token bundle: %w", err)
	}
	return validateEnrollmentTokenBundle(bundle)
}

// ReadEnrollmentTokenBundle reads and parses an enrollment token bundle file.
func ReadEnrollmentTokenBundle(path string) (EnrollmentTokenBundle, error) {
	return ReadEnrollmentTokenBundleWithOptions(path, ReadEnrollmentTokenBundleOptions{})
}

// ReadEnrollmentTokenBundleOptions configures token bundle file loading.
type ReadEnrollmentTokenBundleOptions struct {
	// AllowInsecureFilePermissions permits group/world-readable token files.
	// Enrollment token bundles are bearer secrets, so callers should prefer the
	// default fail-closed behavior. Symlinked and oversized token files are
	// always rejected.
	AllowInsecureFilePermissions bool
}

// ReadEnrollmentTokenBundleWithOptions reads and parses an enrollment token
// bundle file with explicit file-permission policy.
func ReadEnrollmentTokenBundleWithOptions(path string, opts ReadEnrollmentTokenBundleOptions) (EnrollmentTokenBundle, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return EnrollmentTokenBundle{}, fmt.Errorf("enrollment token bundle file is required")
	}
	data, err := readEnrollmentTokenBundleFile(path, opts.AllowInsecureFilePermissions)
	if err != nil {
		return EnrollmentTokenBundle{}, err
	}
	return ParseEnrollmentTokenBundle(data)
}

// EnrollmentTrustMetadata is the verified identity metadata resolved from an
// enrollment token bundle and the certificate redemption response.
type EnrollmentTrustMetadata struct {
	InstanceID        string
	ServerFingerprint string
}

// EnrollmentCSRRequest configures client key and CSR generation for enrollment.
type EnrollmentCSRRequest struct {
	CommonName   string
	Organization []string
	RSABits      int
}

// EnrollmentCSR contains the generated private key and CSR PEM material.
type EnrollmentCSR struct {
	KeyPEM string
	CSRPEM string
}

// GenerateEnrollmentCSR creates an RSA private key and certificate signing
// request suitable for redeeming an enrollment token.
func GenerateEnrollmentCSR(req EnrollmentCSRRequest) (EnrollmentCSR, error) {
	commonName := strings.TrimSpace(req.CommonName)
	if commonName == "" {
		commonName = "iket"
	}
	organization := trimmedNonEmpty(req.Organization)
	if len(organization) == 0 {
		organization = []string{"Iket"}
	}
	rsaBits := req.RSABits
	if rsaBits == 0 {
		rsaBits = 4096
	}
	if rsaBits < 2048 {
		return EnrollmentCSR{}, fmt.Errorf("rsa key size must be at least 2048 bits")
	}

	key, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return EnrollmentCSR{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: organization,
		},
	}, key)
	if err != nil {
		return EnrollmentCSR{}, err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	return EnrollmentCSR{
		KeyPEM: string(keyPEM),
		CSRPEM: string(csrPEM),
	}, nil
}

// ResolveEnrollmentTrustMetadata verifies that bundle and redemption response
// identity metadata agree, then returns the strongest metadata available.
func ResolveEnrollmentTrustMetadata(bundle EnrollmentTokenBundle, redeemed EnrollmentRedeemResponse) (EnrollmentTrustMetadata, error) {
	if err := verifyEnrollmentServerURL(bundle, redeemed); err != nil {
		return EnrollmentTrustMetadata{}, err
	}
	instanceID, err := resolveEnrollmentInstanceID(bundle, redeemed)
	if err != nil {
		return EnrollmentTrustMetadata{}, err
	}
	serverFingerprint, err := resolveEnrollmentServerFingerprint(bundle, redeemed)
	if err != nil {
		return EnrollmentTrustMetadata{}, err
	}
	return EnrollmentTrustMetadata{
		InstanceID:        instanceID,
		ServerFingerprint: serverFingerprint,
	}, nil
}

// EnrollmentTokenRecord is a redacted active or historical enrollment token.
type EnrollmentTokenRecord struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	CreatedAt         time.Time `json:"created_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	UsedAt            time.Time `json:"used_at"`
	ServerURL         string    `json:"server_url"`
	EnrollURL         string    `json:"enroll_url"`
	ClientCN          string    `json:"client_cn"`
	Active            bool      `json:"active"`
	InstanceID        string    `json:"instance_id"`
	ServerFingerprint string    `json:"server_fingerprint"`
}

// EnrollmentTokenList contains token records and the current instance metadata.
type EnrollmentTokenList struct {
	Tokens            []EnrollmentTokenRecord `json:"tokens"`
	InstanceID        string                  `json:"instance_id"`
	ServerFingerprint string                  `json:"server_fingerprint"`
	ActiveCount       int                     `json:"active_count"`
	MaxActiveAllowed  int                     `json:"max_active_allowed"`
}

// RevokeEnrollmentTokenResponse is returned after a token is revoked.
type RevokeEnrollmentTokenResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	ID      string `json:"id"`
	Name    string `json:"name"`
}

// RedeemEnrollmentTokenRequest requests a client certificate using a one-time token.
type RedeemEnrollmentTokenRequest struct {
	Token     string `json:"token"`
	Name      string `json:"name,omitempty"`
	CSRPEM    string `json:"csr_pem"`
	ServerURL string `json:"server_url,omitempty"`
}

// EnrollmentRedeemResponse contains the signed client certificate and trust metadata.
type EnrollmentRedeemResponse struct {
	CertPEM           string    `json:"cert_pem"`
	CAPEM             string    `json:"ca_pem"`
	ServerURL         string    `json:"server_url"`
	Subject           string    `json:"subject"`
	ValidUntil        time.Time `json:"valid_until"`
	InstanceID        string    `json:"instance_id"`
	ServerFingerprint string    `json:"server_fingerprint"`
}

// RedeemEnrollmentTokenBundleRequest redeems a parsed enrollment token bundle.
type RedeemEnrollmentTokenBundleRequest struct {
	Bundle EnrollmentTokenBundle
	CSRPEM string
	Name   string
	// ServerURL overrides the server_url embedded in the bundle when non-empty.
	ServerURL string
	// EnrollURL overrides the enroll_url embedded in the bundle when non-empty.
	EnrollURL string
	// Timeout overrides the default bootstrap HTTP timeout when greater than zero.
	Timeout time.Duration
}

// RedeemEnrollmentTokenBundleFromFileRequest redeems an enrollment token bundle
// file written by the CLI or stored by an integration.
type RedeemEnrollmentTokenBundleFromFileRequest struct {
	Path string
	// ServerURL overrides the server_url embedded in the bundle when non-empty.
	ServerURL string
	// EnrollURL overrides the enroll_url embedded in the bundle when non-empty.
	EnrollURL string
	CSRPEM    string
	Name      string
	// AllowInsecureFilePermissions permits group/world-readable token files.
	// Symlinked token files are always rejected.
	AllowInsecureFilePermissions bool
	// Timeout overrides the default bootstrap HTTP timeout when greater than zero.
	Timeout time.Duration
}

// EnrollWithTokenBundleRequest performs complete client enrollment from a
// parsed token bundle.
type EnrollWithTokenBundleRequest struct {
	Bundle EnrollmentTokenBundle
	// ServerURL overrides the server_url embedded in the bundle when non-empty.
	ServerURL string
	// EnrollURL overrides the enroll_url embedded in the bundle when non-empty.
	EnrollURL    string
	CommonName   string
	Organization []string
	Name         string
	RSABits      int
	// Timeout overrides the default bootstrap HTTP timeout when greater than zero.
	Timeout time.Duration
}

// EnrollFromTokenBundleFileRequest performs complete client enrollment from a
// token bundle file written by the CLI or stored by an integration.
type EnrollFromTokenBundleFileRequest struct {
	Path string
	// ServerURL overrides the server_url embedded in the bundle when non-empty.
	ServerURL string
	// EnrollURL overrides the enroll_url embedded in the bundle when non-empty.
	EnrollURL    string
	CommonName   string
	Organization []string
	Name         string
	RSABits      int
	// AllowInsecureFilePermissions permits group/world-readable token files.
	// Symlinked token files are always rejected.
	AllowInsecureFilePermissions bool
	// Timeout overrides the default bootstrap HTTP timeout when greater than zero.
	Timeout time.Duration
}

// EnrollAndInstallCLIContextRequest performs the complete local onboarding
// flow from a parsed enrollment token bundle.
type EnrollAndInstallCLIContextRequest struct {
	Bundle EnrollmentTokenBundle
	// Name is the CLI context name to create or update.
	Name string
	// ServerURL overrides the server_url embedded in the bundle when non-empty.
	ServerURL string
	// EnrollURL overrides the enroll_url embedded in the bundle when non-empty.
	EnrollURL string
	// Dir defaults to ~/.iket/certs/contexts/<sanitized-name>.
	Dir string

	CommonName   string
	Organization []string
	RSABits      int

	SkipVerify bool
	Strict     bool
	Activate   bool
	// Overwrite must be set when replacing existing files or contexts.
	Overwrite bool

	// AllowInsecureDirectoryPermissions is passed to WriteEnrolledClientMaterial.
	AllowInsecureDirectoryPermissions bool
	// Timeout overrides the default bootstrap HTTP timeout when greater than zero.
	Timeout time.Duration
}

// EnrollAndInstallCLIContextFromTokenBundleFileRequest performs the complete
// local onboarding flow from an enrollment token bundle file.
type EnrollAndInstallCLIContextFromTokenBundleFileRequest struct {
	Path string
	// Name is the CLI context name to create or update.
	Name string
	// ServerURL overrides the server_url embedded in the bundle when non-empty.
	ServerURL string
	// EnrollURL overrides the enroll_url embedded in the bundle when non-empty.
	EnrollURL string
	// Dir defaults to ~/.iket/certs/contexts/<sanitized-name>.
	Dir string

	CommonName   string
	Organization []string
	RSABits      int

	SkipVerify bool
	Strict     bool
	Activate   bool
	// Overwrite must be set when replacing existing files or contexts.
	Overwrite bool

	// AllowInsecureFilePermissions permits group/world-readable token files.
	// Symlinked token files are always rejected.
	AllowInsecureFilePermissions bool
	// AllowInsecureDirectoryPermissions is passed to WriteEnrolledClientMaterial.
	AllowInsecureDirectoryPermissions bool
	// Timeout overrides the default bootstrap HTTP timeout when greater than zero.
	Timeout time.Duration
}

// RedeemEnrollmentTokenBundleResult contains the certificate response plus
// verified trust metadata suitable for saving into a CLI or SDK context.
type RedeemEnrollmentTokenBundleResult struct {
	Response      EnrollmentRedeemResponse
	TrustMetadata EnrollmentTrustMetadata
}

// EnrollAndInstallCLIContextResult contains the verified material and the
// persisted CLI context created by a complete onboarding flow.
type EnrollAndInstallCLIContextResult struct {
	Material EnrolledClientMaterial
	InstalledCLIContext
}

// EnrolledClientMaterial contains the generated private key and certificate
// material from a completed enrollment.
type EnrolledClientMaterial struct {
	KeyPEM        string
	CSRPEM        string
	CertPEM       string
	CAPEM         string
	ServerURL     string
	Subject       string
	ValidUntil    time.Time
	TrustMetadata EnrollmentTrustMetadata
	Response      EnrollmentRedeemResponse
}

// EnrollmentClientOptions configures a bootstrap client for token redemption.
type EnrollmentClientOptions struct {
	EnrollURL string
	CAPEM     string
	Timeout   time.Duration
}

// NewEnrollmentClient creates a client for redeeming enrollment tokens.
func NewEnrollmentClient(opts EnrollmentClientOptions) (*Client, error) {
	enrollURL := strings.TrimSpace(opts.EnrollURL)
	if enrollURL == "" {
		return nil, fmt.Errorf("enroll URL is required")
	}
	parsed, err := url.Parse(enrollURL)
	if err != nil {
		return nil, fmt.Errorf("invalid enroll URL %q: %w", enrollURL, err)
	}
	if !parsed.IsAbs() || parsed.Host == "" {
		return nil, fmt.Errorf("enroll URL must include scheme and host")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("enroll URL scheme must be http or https")
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	httpClient := &http.Client{Timeout: timeout}
	if parsed.Scheme == "https" {
		tlsConfig := &tls.Config{}
		if strings.TrimSpace(opts.CAPEM) != "" {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(opts.CAPEM)) {
				return nil, fmt.Errorf("parse enrollment ca_pem: no PEM certificate found")
			}
			tlsConfig.RootCAs = pool
		}
		httpClient.Transport = &http.Transport{TLSClientConfig: tlsConfig}
	}

	return New(Options{
		BaseURL:    parsed.Scheme + "://" + parsed.Host,
		HTTPClient: httpClient,
	})
}

// RedeemEnrollmentTokenBundle redeems a parsed enrollment bundle and verifies
// that local bundle metadata agrees with the enrollment response before
// returning trust metadata to persist.
func RedeemEnrollmentTokenBundle(ctx context.Context, req RedeemEnrollmentTokenBundleRequest) (RedeemEnrollmentTokenBundleResult, error) {
	bundle, err := validateEnrollmentTokenBundle(req.Bundle)
	if err != nil {
		return RedeemEnrollmentTokenBundleResult{}, err
	}
	bundle = completeEnrollmentTokenBundleURLs(bundle, req.ServerURL, req.EnrollURL)
	if _, err := ResolveEnrollmentTrustMetadata(bundle, EnrollmentRedeemResponse{}); err != nil {
		return RedeemEnrollmentTokenBundleResult{}, err
	}

	client, err := NewEnrollmentClient(EnrollmentClientOptions{
		EnrollURL: bundle.EnrollURL,
		CAPEM:     bundle.CAPEM,
		Timeout:   req.Timeout,
	})
	if err != nil {
		return RedeemEnrollmentTokenBundleResult{}, err
	}
	redeemed, err := client.RedeemEnrollmentTokenAt(ctx, bundle.EnrollURL, RedeemEnrollmentTokenRequest{
		Token:     bundle.Token,
		Name:      req.Name,
		CSRPEM:    req.CSRPEM,
		ServerURL: bundle.ServerURL,
	})
	if err != nil {
		return RedeemEnrollmentTokenBundleResult{}, err
	}
	trustMetadata, err := ResolveEnrollmentTrustMetadata(bundle, redeemed)
	if err != nil {
		return RedeemEnrollmentTokenBundleResult{}, err
	}
	return RedeemEnrollmentTokenBundleResult{
		Response:      redeemed,
		TrustMetadata: trustMetadata,
	}, nil
}

// RedeemEnrollmentTokenBundleFromFile reads, redeems, and verifies an
// enrollment token bundle file in one call.
func RedeemEnrollmentTokenBundleFromFile(ctx context.Context, req RedeemEnrollmentTokenBundleFromFileRequest) (RedeemEnrollmentTokenBundleResult, error) {
	bundle, err := ReadEnrollmentTokenBundleWithOptions(req.Path, ReadEnrollmentTokenBundleOptions{
		AllowInsecureFilePermissions: req.AllowInsecureFilePermissions,
	})
	if err != nil {
		return RedeemEnrollmentTokenBundleResult{}, err
	}
	return RedeemEnrollmentTokenBundle(ctx, RedeemEnrollmentTokenBundleRequest{
		Bundle:    bundle,
		ServerURL: req.ServerURL,
		EnrollURL: req.EnrollURL,
		CSRPEM:    req.CSRPEM,
		Name:      req.Name,
		Timeout:   req.Timeout,
	})
}

// EnrollWithTokenBundle generates client key material, redeems the bundle, and
// returns verified enrollment material ready for secure persistence.
func EnrollWithTokenBundle(ctx context.Context, req EnrollWithTokenBundleRequest) (EnrolledClientMaterial, error) {
	bundle, err := validateEnrollmentTokenBundle(req.Bundle)
	if err != nil {
		return EnrolledClientMaterial{}, err
	}
	bundle = completeEnrollmentTokenBundleURLs(bundle, req.ServerURL, req.EnrollURL)
	if _, err := ResolveEnrollmentTrustMetadata(bundle, EnrollmentRedeemResponse{}); err != nil {
		return EnrolledClientMaterial{}, err
	}

	csr, err := GenerateEnrollmentCSR(EnrollmentCSRRequest{
		CommonName:   firstNonEmpty(req.CommonName, bundle.ClientCN),
		Organization: req.Organization,
		RSABits:      req.RSABits,
	})
	if err != nil {
		return EnrolledClientMaterial{}, err
	}
	redeemed, err := RedeemEnrollmentTokenBundle(ctx, RedeemEnrollmentTokenBundleRequest{
		Bundle:  bundle,
		CSRPEM:  csr.CSRPEM,
		Name:    req.Name,
		Timeout: req.Timeout,
	})
	if err != nil {
		return EnrolledClientMaterial{}, err
	}
	cert, err := verifyEnrolledClientCertificate(csr, redeemed.Response)
	if err != nil {
		return EnrolledClientMaterial{}, err
	}
	return enrolledClientMaterial(csr, redeemed, bundle, cert), nil
}

// EnrollFromTokenBundleFile reads a token bundle file, generates client key
// material, redeems it, and returns verified enrollment material.
func EnrollFromTokenBundleFile(ctx context.Context, req EnrollFromTokenBundleFileRequest) (EnrolledClientMaterial, error) {
	bundle, err := ReadEnrollmentTokenBundleWithOptions(req.Path, ReadEnrollmentTokenBundleOptions{
		AllowInsecureFilePermissions: req.AllowInsecureFilePermissions,
	})
	if err != nil {
		return EnrolledClientMaterial{}, err
	}
	return EnrollWithTokenBundle(ctx, EnrollWithTokenBundleRequest{
		Bundle:       bundle,
		ServerURL:    req.ServerURL,
		EnrollURL:    req.EnrollURL,
		CommonName:   req.CommonName,
		Organization: req.Organization,
		Name:         req.Name,
		RSABits:      req.RSABits,
		Timeout:      req.Timeout,
	})
}

// EnrollAndInstallCLIContext redeems a token bundle, securely persists the
// enrolled client material, and registers a ready-to-use CLI context.
func EnrollAndInstallCLIContext(ctx context.Context, req EnrollAndInstallCLIContextRequest) (EnrollAndInstallCLIContextResult, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return EnrollAndInstallCLIContextResult{}, fmt.Errorf("CLI context name is required")
	}
	bundle, err := validateEnrollmentTokenBundle(req.Bundle)
	if err != nil {
		return EnrollAndInstallCLIContextResult{}, err
	}
	bundle = completeEnrollmentTokenBundleURLs(bundle, req.ServerURL, req.EnrollURL)
	if strings.TrimSpace(bundle.ServerURL) == "" {
		return EnrollAndInstallCLIContextResult{}, fmt.Errorf("server_url is required before installing a CLI context")
	}
	if !req.Overwrite {
		exists, err := cliContextExists(name)
		if err != nil {
			return EnrollAndInstallCLIContextResult{}, err
		}
		if exists {
			return EnrollAndInstallCLIContextResult{}, fmt.Errorf("CLI context %q already exists", name)
		}
	}

	commonName := strings.TrimSpace(req.CommonName)
	if commonName == "" && strings.TrimSpace(bundle.ClientCN) == "" {
		commonName = name
	}
	material, err := EnrollWithTokenBundle(ctx, EnrollWithTokenBundleRequest{
		Bundle:       bundle,
		ServerURL:    req.ServerURL,
		EnrollURL:    req.EnrollURL,
		CommonName:   commonName,
		Organization: req.Organization,
		Name:         name,
		RSABits:      req.RSABits,
		Timeout:      req.Timeout,
	})
	if err != nil {
		return EnrollAndInstallCLIContextResult{}, err
	}
	installed, err := InstallEnrolledCLIContext(InstallEnrolledCLIContextRequest{
		Name:                              name,
		Material:                          material,
		Dir:                               req.Dir,
		ServerURL:                         req.ServerURL,
		SkipVerify:                        req.SkipVerify,
		Strict:                            req.Strict,
		Activate:                          req.Activate,
		Overwrite:                         req.Overwrite,
		AllowInsecureDirectoryPermissions: req.AllowInsecureDirectoryPermissions,
	})
	if err != nil {
		return EnrollAndInstallCLIContextResult{}, err
	}
	return EnrollAndInstallCLIContextResult{
		Material:            material,
		InstalledCLIContext: installed,
	}, nil
}

// EnrollAndInstallCLIContextFromTokenBundleFile reads an enrollment token bundle
// file, redeems it, securely persists the material, and registers a CLI context.
func EnrollAndInstallCLIContextFromTokenBundleFile(ctx context.Context, req EnrollAndInstallCLIContextFromTokenBundleFileRequest) (EnrollAndInstallCLIContextResult, error) {
	bundle, err := ReadEnrollmentTokenBundleWithOptions(req.Path, ReadEnrollmentTokenBundleOptions{
		AllowInsecureFilePermissions: req.AllowInsecureFilePermissions,
	})
	if err != nil {
		return EnrollAndInstallCLIContextResult{}, err
	}
	return EnrollAndInstallCLIContext(ctx, EnrollAndInstallCLIContextRequest{
		Bundle:                            bundle,
		Name:                              req.Name,
		ServerURL:                         req.ServerURL,
		EnrollURL:                         req.EnrollURL,
		Dir:                               req.Dir,
		CommonName:                        req.CommonName,
		Organization:                      req.Organization,
		RSABits:                           req.RSABits,
		SkipVerify:                        req.SkipVerify,
		Strict:                            req.Strict,
		Activate:                          req.Activate,
		Overwrite:                         req.Overwrite,
		AllowInsecureDirectoryPermissions: req.AllowInsecureDirectoryPermissions,
		Timeout:                           req.Timeout,
	})
}

// CreateEnrollmentToken creates a one-time enrollment token on the management API.
func (c *Client) CreateEnrollmentToken(ctx context.Context, req CreateEnrollmentTokenRequest) (EnrollmentTokenBundle, error) {
	body, err := c.DoContext(ctx, http.MethodPost, enrollmentTokensPath, req)
	if err != nil {
		return EnrollmentTokenBundle{}, err
	}
	bundle, err := decodeDataResponse[EnrollmentTokenBundle](body, "create enrollment token")
	if err != nil {
		return EnrollmentTokenBundle{}, err
	}
	return validateEnrollmentTokenBundle(bundle)
}

// ListEnrollmentTokens returns redacted enrollment tokens plus current instance metadata.
func (c *Client) ListEnrollmentTokens(ctx context.Context) (EnrollmentTokenList, error) {
	body, err := c.DoContext(ctx, http.MethodGet, enrollmentTokensPath, nil)
	if err != nil {
		return EnrollmentTokenList{}, err
	}
	var tokens EnrollmentTokenList
	if err := json.Unmarshal(body, &tokens); err != nil {
		return EnrollmentTokenList{}, fmt.Errorf("parse enrollment tokens: %w", err)
	}
	return tokens, nil
}

// RevokeEnrollmentToken revokes an enrollment token by id.
func (c *Client) RevokeEnrollmentToken(ctx context.Context, id string) (RevokeEnrollmentTokenResponse, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return RevokeEnrollmentTokenResponse{}, fmt.Errorf("enrollment token id is required")
	}
	body, err := c.DoContext(ctx, http.MethodDelete, enrollmentTokensPath+"/"+url.PathEscape(id), nil)
	if err != nil {
		return RevokeEnrollmentTokenResponse{}, err
	}

	var wrapper struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &wrapper); err != nil {
		return RevokeEnrollmentTokenResponse{}, fmt.Errorf("parse revoke enrollment token response: %w", err)
	}
	return RevokeEnrollmentTokenResponse{
		Success: wrapper.Success,
		Message: wrapper.Message,
		ID:      wrapper.Data.ID,
		Name:    wrapper.Data.Name,
	}, nil
}

// RedeemEnrollmentToken redeems a one-time token against the client's base URL.
func (c *Client) RedeemEnrollmentToken(ctx context.Context, req RedeemEnrollmentTokenRequest) (EnrollmentRedeemResponse, error) {
	return c.RedeemEnrollmentTokenAt(ctx, enrollmentRedeemPath, req)
}

// RedeemEnrollmentTokenAt redeems a one-time token against a specific enroll URL.
func (c *Client) RedeemEnrollmentTokenAt(ctx context.Context, enrollURL string, req RedeemEnrollmentTokenRequest) (EnrollmentRedeemResponse, error) {
	token, err := normalizeEnrollmentToken(req.Token)
	if err != nil {
		return EnrollmentRedeemResponse{}, err
	}
	req.Token = token
	if strings.TrimSpace(req.CSRPEM) == "" {
		return EnrollmentRedeemResponse{}, fmt.Errorf("csr_pem is required")
	}
	enrollURL = strings.TrimSpace(enrollURL)
	if enrollURL == "" {
		enrollURL = enrollmentRedeemPath
	}
	body, err := c.DoContext(ctx, http.MethodPost, enrollURL, req)
	if err != nil {
		return EnrollmentRedeemResponse{}, err
	}
	return decodeDataResponse[EnrollmentRedeemResponse](body, "redeem enrollment token")
}

// ValidateEnrollmentTokenBundle normalizes and validates a parsed enrollment
// token bundle before callers attempt redemption or local context installation.
func ValidateEnrollmentTokenBundle(bundle EnrollmentTokenBundle) (EnrollmentTokenBundle, error) {
	return validateEnrollmentTokenBundle(bundle)
}

func decodeDataResponse[T any](body []byte, action string) (T, error) {
	var zero T
	var wrapper struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
		Data    T      `json:"data"`
		Error   struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &wrapper); err != nil {
		return zero, fmt.Errorf("parse %s response: %w", action, err)
	}
	if !wrapper.Success {
		message := firstNonEmpty(wrapper.Error.Message, wrapper.Message, "request was not successful")
		return zero, fmt.Errorf("%s failed: %s", action, message)
	}
	return wrapper.Data, nil
}

func validateEnrollmentTokenBundle(bundle EnrollmentTokenBundle) (EnrollmentTokenBundle, error) {
	bundle.Token = strings.TrimSpace(bundle.Token)
	bundle.ServerURL = strings.TrimSpace(bundle.ServerURL)
	bundle.EnrollURL = strings.TrimSpace(bundle.EnrollURL)
	bundle.ClientCN = strings.TrimSpace(bundle.ClientCN)
	bundle.InstanceID = strings.TrimSpace(bundle.InstanceID)
	bundle.ServerFingerprint = strings.TrimSpace(bundle.ServerFingerprint)
	if bundle.Token == "" {
		return EnrollmentTokenBundle{}, fmt.Errorf("enrollment token bundle is missing token")
	}
	token, err := normalizeEnrollmentToken(bundle.Token)
	if err != nil {
		return EnrollmentTokenBundle{}, fmt.Errorf("enrollment token bundle has invalid token: %w", err)
	}
	bundle.Token = token
	return bundle, nil
}

func normalizeEnrollmentToken(token string) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("enrollment token is required")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || !isEnrollmentTokenComponent(parts[0]) || !isEnrollmentTokenComponent(parts[1]) {
		return "", fmt.Errorf("enrollment token must use id.secret format with safe non-empty components up to %d characters each", maxEnrollmentTokenComponentLength)
	}
	return token, nil
}

func isEnrollmentTokenComponent(value string) bool {
	if value == "" || len(value) > maxEnrollmentTokenComponentLength {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

func validateEnrollmentTokenBundleFile(path string, allowInsecure bool) error {
	_, err := statEnrollmentTokenBundleFile(path, allowInsecure)
	return err
}

func statEnrollmentTokenBundleFile(path string, allowInsecure bool) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("enrollment token bundle file %s is a directory", path)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("enrollment token bundle file %s is a symlink", path)
	}
	if info.Size() > maxEnrollmentTokenBundleFileBytes {
		return nil, enrollmentTokenBundleFileTooLargeError(path, info.Size())
	}
	if allowInsecure || runtime.GOOS == "windows" {
		return info, nil
	}
	permissions := info.Mode().Perm()
	if permissions&0077 != 0 {
		return nil, fmt.Errorf("enrollment token bundle file %s has insecure permissions %04o; expected 0600 or stricter", path, permissions)
	}
	return info, nil
}

func readEnrollmentTokenBundleFile(path string, allowInsecure bool) ([]byte, error) {
	infoBefore, err := statEnrollmentTokenBundleFile(path, allowInsecure)
	if err != nil {
		return nil, err
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	openInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	infoAfter, err := statEnrollmentTokenBundleFile(path, allowInsecure)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(infoBefore, infoAfter) || !os.SameFile(openInfo, infoAfter) {
		return nil, fmt.Errorf("enrollment token bundle file %s changed while being read", path)
	}

	data, err := io.ReadAll(io.LimitReader(file, maxEnrollmentTokenBundleFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxEnrollmentTokenBundleFileBytes {
		return nil, enrollmentTokenBundleFileTooLargeError(path, int64(len(data)))
	}
	return data, nil
}

func enrollmentTokenBundleFileTooLargeError(path string, size int64) error {
	return fmt.Errorf("enrollment token bundle file %s is too large (%d bytes); expected at most %d bytes", path, size, maxEnrollmentTokenBundleFileBytes)
}

func resolveEnrollmentInstanceID(bundle EnrollmentTokenBundle, redeemed EnrollmentRedeemResponse) (string, error) {
	responseID := firstNonEmpty(redeemed.InstanceID)
	bundleID := firstNonEmpty(bundle.InstanceID)
	if responseID != "" && bundleID != "" && responseID != bundleID {
		return "", fmt.Errorf("enrollment response instance_id does not match enrollment bundle instance_id")
	}
	return firstNonEmpty(responseID, bundleID), nil
}

func resolveEnrollmentServerFingerprint(bundle EnrollmentTokenBundle, redeemed EnrollmentRedeemResponse) (string, error) {
	sources := []struct {
		name  string
		value string
	}{
		{name: "enrollment response server_fingerprint", value: normalizeFingerprint(redeemed.ServerFingerprint)},
		{name: "enrollment bundle server_fingerprint", value: normalizeFingerprint(bundle.ServerFingerprint)},
		{name: "enrollment response ca_pem", value: certificatePEMFingerprint(redeemed.CAPEM)},
		{name: "enrollment bundle ca_pem", value: certificatePEMFingerprint(bundle.CAPEM)},
	}
	for i := 0; i < len(sources); i++ {
		for j := i + 1; j < len(sources); j++ {
			left := sources[i].value
			right := sources[j].value
			if left == "" || right == "" || left == right {
				continue
			}
			return "", fmt.Errorf("%s does not match %s", sources[i].name, sources[j].name)
		}
	}
	for _, source := range sources {
		if source.value != "" {
			return source.value, nil
		}
	}
	return "", nil
}

func verifyEnrollmentServerURL(bundle EnrollmentTokenBundle, redeemed EnrollmentRedeemResponse) error {
	bundleURL := strings.TrimSpace(bundle.ServerURL)
	responseURL := strings.TrimSpace(redeemed.ServerURL)
	if bundleURL == "" || responseURL == "" {
		return nil
	}
	normalizedBundleURL, err := normalizeEnrollmentServerURLForCompare("enrollment bundle server_url", bundleURL)
	if err != nil {
		return err
	}
	normalizedResponseURL, err := normalizeEnrollmentServerURLForCompare("enrollment response server_url", responseURL)
	if err != nil {
		return err
	}
	if normalizedBundleURL != normalizedResponseURL {
		return fmt.Errorf("enrollment response server_url does not match enrollment bundle server_url")
	}
	return nil
}

func normalizeEnrollmentServerURLForCompare(label, raw string) (string, error) {
	normalized, err := normalizeBaseURL(raw)
	if err != nil {
		return "", fmt.Errorf("%s is invalid: %w", label, err)
	}
	return normalized, nil
}

func verifyEnrolledClientCertificate(csr EnrollmentCSR, redeemed EnrollmentRedeemResponse) (*x509.Certificate, error) {
	key, err := parseEnrollmentPrivateKeyPEM(csr.KeyPEM)
	if err != nil {
		return nil, err
	}
	request, err := parseEnrollmentCSRPEM(csr.CSRPEM)
	if err != nil {
		return nil, err
	}
	cert, err := parseEnrollmentCertificatePEM("enrollment response cert_pem", redeemed.CertPEM)
	if err != nil {
		return nil, err
	}
	caCert, err := parseEnrollmentCertificatePEM("enrollment response ca_pem", redeemed.CAPEM)
	if err != nil {
		return nil, err
	}
	currentTime := time.Now()
	if err := validateEnrollmentCACertificateProfile(caCert, currentTime); err != nil {
		return nil, err
	}
	if !rsaPublicKeysEqual(cert.PublicKey, key.Public()) {
		return nil, fmt.Errorf("enrollment response cert_pem public key does not match generated private key")
	}
	if !rsaPublicKeysEqual(cert.PublicKey, request.PublicKey) {
		return nil, fmt.Errorf("enrollment response cert_pem public key does not match generated CSR")
	}
	if err := validateEnrolledClientCertificateProfile(cert); err != nil {
		return nil, err
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: currentTime,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("verify enrollment response cert_pem against ca_pem: %w", err)
	}
	if responseSubject := strings.TrimSpace(redeemed.Subject); responseSubject != "" && responseSubject != cert.Subject.String() {
		return nil, fmt.Errorf("enrollment response subject does not match cert_pem subject")
	}
	if !redeemed.ValidUntil.IsZero() && !enrollmentCertificateTimesEqual(redeemed.ValidUntil, cert.NotAfter) {
		return nil, fmt.Errorf("enrollment response valid_until does not match cert_pem NotAfter")
	}
	return cert, nil
}

func validateEnrollmentCACertificateProfile(cert *x509.Certificate, currentTime time.Time) error {
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return fmt.Errorf("enrollment response ca_pem must be a CA certificate")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("enrollment response ca_pem must be allowed to sign certificates")
	}
	if currentTime.Before(cert.NotBefore) {
		return fmt.Errorf("enrollment response ca_pem is not valid yet")
	}
	if currentTime.After(cert.NotAfter) {
		return fmt.Errorf("enrollment response ca_pem is expired")
	}
	return nil
}

func validateEnrolledClientCertificateProfile(cert *x509.Certificate) error {
	if cert.IsCA {
		return fmt.Errorf("enrollment response cert_pem must be a leaf client certificate, not a CA certificate")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		return fmt.Errorf("enrollment response cert_pem must not be allowed to sign certificates")
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("enrollment response cert_pem must be allowed to sign client authentication handshakes")
	}
	if !certificateHasExtendedKeyUsage(cert, x509.ExtKeyUsageClientAuth) {
		return fmt.Errorf("enrollment response cert_pem must include client authentication extended key usage")
	}
	return nil
}

func certificateHasExtendedKeyUsage(cert *x509.Certificate, usage x509.ExtKeyUsage) bool {
	for _, candidate := range cert.ExtKeyUsage {
		if candidate == usage {
			return true
		}
	}
	return false
}

func enrollmentCertificateTimesEqual(left, right time.Time) bool {
	return left.UTC().Truncate(time.Second).Equal(right.UTC().Truncate(time.Second))
}

func parseEnrollmentPrivateKeyPEM(keyPEM string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(keyPEM)))
	if block == nil {
		return nil, fmt.Errorf("generated enrollment private key PEM is invalid")
	}
	if block.Type != "RSA PRIVATE KEY" {
		return nil, fmt.Errorf("generated enrollment private key PEM has unexpected type %q", block.Type)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse generated enrollment private key: %w", err)
	}
	return key, nil
}

func parseEnrollmentCSRPEM(csrPEM string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(csrPEM)))
	if block == nil {
		return nil, fmt.Errorf("generated enrollment csr_pem is invalid")
	}
	if block.Type != "CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("generated enrollment csr_pem has unexpected type %q", block.Type)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse generated enrollment csr_pem: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("verify generated enrollment csr_pem signature: %w", err)
	}
	return csr, nil
}

func parseEnrollmentCertificatePEM(label, certPEM string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil {
		return nil, fmt.Errorf("%s is invalid", label)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s must contain exactly one certificate PEM block", label)
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s has unexpected type %q", label, block.Type)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", label, err)
	}
	return cert, nil
}

func rsaPublicKeysEqual(left, right any) bool {
	leftKey, ok := enrollmentRSAPublicKey(left)
	if !ok {
		return false
	}
	rightKey, ok := enrollmentRSAPublicKey(right)
	if !ok {
		return false
	}
	return leftKey.E == rightKey.E && leftKey.N.Cmp(rightKey.N) == 0
}

func enrollmentRSAPublicKey(value any) (*rsa.PublicKey, bool) {
	switch key := value.(type) {
	case *rsa.PublicKey:
		return key, key != nil
	case rsa.PublicKey:
		return &key, true
	default:
		return nil, false
	}
}

func enrolledClientMaterial(csr EnrollmentCSR, redeemed RedeemEnrollmentTokenBundleResult, bundle EnrollmentTokenBundle, cert *x509.Certificate) EnrolledClientMaterial {
	resp := redeemed.Response
	subject := strings.TrimSpace(resp.Subject)
	validUntil := resp.ValidUntil
	if cert != nil {
		subject = cert.Subject.String()
		validUntil = cert.NotAfter
		resp.Subject = subject
		resp.ValidUntil = validUntil
	}
	return EnrolledClientMaterial{
		KeyPEM:        csr.KeyPEM,
		CSRPEM:        csr.CSRPEM,
		CertPEM:       resp.CertPEM,
		CAPEM:         resp.CAPEM,
		ServerURL:     firstNonEmpty(bundle.ServerURL, resp.ServerURL),
		Subject:       subject,
		ValidUntil:    validUntil,
		TrustMetadata: redeemed.TrustMetadata,
		Response:      resp,
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func trimmedNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
