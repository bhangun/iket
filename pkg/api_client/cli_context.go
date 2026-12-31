package api_client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	cliConfigLockTimeout      = 5 * time.Second
	cliConfigLockPollInterval = 25 * time.Millisecond
	cliConfigLockStaleAfter   = 30 * time.Second
)

// CLIContext mirrors the portable subset of ~/.iket/cli-config.yaml.
type CLIContext struct {
	ServerURL         string `yaml:"server_url"`
	CertFile          string `yaml:"cert_file"`
	KeyFile           string `yaml:"key_file"`
	CAFile            string `yaml:"ca_file"`
	SkipVerify        bool   `yaml:"skip_verify"`
	Strict            bool   `yaml:"strict,omitempty"`
	InstanceID        string `yaml:"instance_id,omitempty"`
	ServerFingerprint string `yaml:"server_fingerprint,omitempty"`
}

// SaveCLIContextRequest configures writing an Iket CLI context.
type SaveCLIContextRequest struct {
	Name      string
	Context   CLIContext
	Activate  bool
	Overwrite bool
}

// SavedCLIContext describes a CLI context written to ~/.iket/cli-config.yaml.
type SavedCLIContext struct {
	Name       string
	Context    CLIContext
	ConfigPath string
}

// CLIContextListItem describes one named CLI context.
type CLIContextListItem struct {
	Name    string
	Context CLIContext
	Active  bool
}

// CLIContextList contains all configured CLI contexts in deterministic name
// order.
type CLIContextList struct {
	CurrentContext string
	Contexts       []CLIContextListItem
	ConfigPath     string
}

// UsedCLIContext describes the active context selected by UseCLIContext.
type UsedCLIContext struct {
	Name       string
	Context    CLIContext
	ConfigPath string
}

// DeletedCLIContext describes a context removed from the CLI config.
type DeletedCLIContext struct {
	Name           string
	Context        CLIContext
	CurrentContext string
	ConfigPath     string
}

// CLIContextClientOptions configures SDK client construction from the local
// iket CLI context registry.
type CLIContextClientOptions struct {
	// Name selects a CLI context. Empty uses the current context.
	Name string
	// UseEnvOverrides applies the same IKET_SERVER_URL / IKET_CERT_FILE /
	// IKET_KEY_FILE / IKET_CA_FILE / IKET_SKIP_VERIFY / IKET_INSTANCE_ID /
	// IKET_SERVER_FINGERPRINT override rules used by the iket CLI.
	UseEnvOverrides bool
	// UseBasicAuthEnv applies IKET_ADMIN_USER / IKET_ADMIN_PASSWORD or the
	// context-specific IKET_ADMIN_USER_<CONTEXT> /
	// IKET_ADMIN_PASSWORD_<CONTEXT> pair without storing credentials in config.
	UseBasicAuthEnv bool
}

// InstallEnrolledCLIContextRequest persists enrolled client material and
// registers a ready-to-use CLI context.
type InstallEnrolledCLIContextRequest struct {
	Name     string
	Material EnrolledClientMaterial
	// Dir defaults to ~/.iket/certs/contexts/<sanitized-name>.
	Dir string
	// ServerURL overrides the server URL from the enrolled material.
	ServerURL string

	SkipVerify bool
	Strict     bool
	Activate   bool
	// Overwrite must be set when replacing existing files or contexts.
	Overwrite bool
	// AllowInsecureDirectoryPermissions is passed to WriteEnrolledClientMaterial.
	AllowInsecureDirectoryPermissions bool
}

// InstalledCLIContext contains the files and context written during enrollment.
type InstalledCLIContext struct {
	Name       string
	Context    CLIContext
	Files      EnrolledClientMaterialFiles
	ConfigPath string
}

type cliConfig struct {
	CurrentContext string                `yaml:"current_context"`
	Contexts       map[string]CLIContext `yaml:"contexts"`

	ServerURL  string `yaml:"server_url,omitempty"`
	CertFile   string `yaml:"cert_file,omitempty"`
	KeyFile    string `yaml:"key_file,omitempty"`
	CAFile     string `yaml:"ca_file,omitempty"`
	SkipVerify bool   `yaml:"skip_verify,omitempty"`
}

// NewFromCLIContext creates an SDK client from an existing iket CLI context.
// Pass an empty name to use the current context.
func NewFromCLIContext(name string) (*Client, error) {
	return NewFromCLIContextOptions(CLIContextClientOptions{Name: name})
}

// NewFromCLIContextWithBasicAuthEnv creates an SDK client from a CLI context
// and applies admin Basic Auth credentials from the same environment variables
// used by the iket CLI. Credentials are never read from or written to the CLI
// config file.
func NewFromCLIContextWithBasicAuthEnv(name string) (*Client, error) {
	return NewFromCLIContextOptions(CLIContextClientOptions{
		Name:            name,
		UseBasicAuthEnv: true,
	})
}

// NewFromCLIContextWithEnvOverrides creates an SDK client from a CLI context
// while honoring the same IKET_* context override environment variables as the
// iket CLI.
func NewFromCLIContextWithEnvOverrides(name string) (*Client, error) {
	return NewFromCLIContextOptions(CLIContextClientOptions{
		Name:            name,
		UseEnvOverrides: true,
	})
}

// NewFromCLIContextOptions creates an SDK client from a CLI context using
// explicit opt-ins for CLI-compatible env override and Basic Auth behavior.
func NewFromCLIContextOptions(opts CLIContextClientOptions) (*Client, error) {
	contextName, ctx, err := loadCLIContextEntryForOptions(opts)
	if err != nil {
		return nil, err
	}
	credentials := BasicAuthEnvCredentials{}
	if opts.UseBasicAuthEnv {
		credentials, _, err = BasicAuthCredentialsFromEnv(contextName)
		if err != nil {
			return nil, err
		}
	}
	return newClientFromCLIContext(ctx, credentials)
}

func newClientFromCLIContext(ctx CLIContext, credentials BasicAuthEnvCredentials) (*Client, error) {
	return New(Options{
		BaseURL:                   ctx.ServerURL,
		SkipVerify:                ctx.SkipVerify,
		CAFile:                    ctx.CAFile,
		CertFile:                  ctx.CertFile,
		KeyFile:                   ctx.KeyFile,
		ExpectedInstanceID:        ctx.InstanceID,
		ExpectedServerFingerprint: ctx.ServerFingerprint,
		BasicAuthUsername:         credentials.Username,
		BasicAuthPassword:         credentials.Password,
	})
}

// NewVerifiedFromCLIContext creates an SDK client from a CLI context and
// verifies any saved instance_id or server_fingerprint metadata before
// returning it. Pass an empty name to use the current context.
func NewVerifiedFromCLIContext(ctx context.Context, name string) (*Client, error) {
	return NewVerifiedFromCLIContextOptions(ctx, CLIContextClientOptions{Name: name})
}

// NewVerifiedFromCLIContextWithBasicAuthEnv creates an SDK client from a CLI
// context, applies admin Basic Auth credentials from environment variables, and
// verifies saved instance_id or server_fingerprint metadata before returning it.
func NewVerifiedFromCLIContextWithBasicAuthEnv(ctx context.Context, name string) (*Client, error) {
	return NewVerifiedFromCLIContextOptions(ctx, CLIContextClientOptions{
		Name:            name,
		UseBasicAuthEnv: true,
	})
}

// NewVerifiedFromCLIContextWithEnvOverrides creates an SDK client from a CLI
// context while honoring IKET_* context override env vars, then verifies saved
// or overridden identity metadata before returning it.
func NewVerifiedFromCLIContextWithEnvOverrides(ctx context.Context, name string) (*Client, error) {
	return NewVerifiedFromCLIContextOptions(ctx, CLIContextClientOptions{
		Name:            name,
		UseEnvOverrides: true,
	})
}

// NewVerifiedFromCLIContextOptions creates an SDK client from a CLI context and
// verifies saved or overridden identity metadata before returning it.
func NewVerifiedFromCLIContextOptions(ctx context.Context, opts CLIContextClientOptions) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	client, err := NewFromCLIContextOptions(opts)
	if err != nil {
		return nil, err
	}
	if err := client.VerifyIdentity(ctx); err != nil {
		return nil, fmt.Errorf("verify CLI context identity: %w", err)
	}
	return client, nil
}

// LoadCLIContext loads a context from ~/.iket/cli-config.yaml without requiring
// applications to duplicate the CLI config parsing rules.
func LoadCLIContext(name string) (CLIContext, error) {
	_, ctx, err := loadCLIContextEntry(name)
	return ctx, err
}

// LoadCLIContextWithEnvOverrides loads a CLI context while honoring the same
// IKET_* context override environment variables as the iket CLI.
func LoadCLIContextWithEnvOverrides(name string) (CLIContext, error) {
	_, ctx, err := loadCLIContextEntryForOptions(CLIContextClientOptions{
		Name:            name,
		UseEnvOverrides: true,
	})
	return ctx, err
}

func loadCLIContextEntryForOptions(opts CLIContextClientOptions) (string, CLIContext, error) {
	if opts.UseEnvOverrides {
		return loadCLIContextEntryWithEnvOverrides(opts.Name)
	}
	return loadCLIContextEntry(opts.Name)
}

func loadCLIContextEntryWithEnvOverrides(name string) (string, CLIContext, error) {
	contextName := strings.TrimSpace(name)
	if ctx, ok := cliContextEnvOverrides(); ok {
		if contextName == "" {
			contextName = currentCLIContextName()
		}
		return contextName, ctx, nil
	}
	return loadCLIContextEntryWithCLIFallback(name)
}

func loadCLIContextEntryWithCLIFallback(name string) (string, CLIContext, error) {
	requestedName := strings.TrimSpace(name)
	configPath, err := defaultCLIConfigPath()
	if err != nil {
		if requestedName == "" {
			return defaultCLIContextEntry()
		}
		return "", CLIContext{}, err
	}
	cfg, err := readCLIConfigFile(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if requestedName == "" {
				return defaultCLIContextEntry()
			}
			return "", CLIContext{}, fmt.Errorf("CLI context %q not found", requestedName)
		}
		return "", CLIContext{}, err
	}

	contextName := requestedName
	if contextName == "" {
		contextName = strings.TrimSpace(cfg.CurrentContext)
	}
	if contextName != "" {
		if ctx, ok := cfg.Contexts[contextName]; ok {
			if strings.TrimSpace(ctx.ServerURL) == "" {
				return "", CLIContext{}, fmt.Errorf("CLI context %q has no server_url", contextName)
			}
			return contextName, normalizeCLIContextForRead(ctx), nil
		}
		if requestedName != "" {
			return "", CLIContext{}, fmt.Errorf("CLI context %q not found", contextName)
		}
	}

	if fallbackName := firstSortedCLIContextName(cfg.Contexts); fallbackName != "" {
		ctx := cfg.Contexts[fallbackName]
		if strings.TrimSpace(ctx.ServerURL) == "" {
			return "", CLIContext{}, fmt.Errorf("CLI context %q has no server_url", fallbackName)
		}
		return fallbackName, normalizeCLIContextForRead(ctx), nil
	}
	return defaultCLIContextEntry()
}

func loadCLIContextEntry(name string) (string, CLIContext, error) {
	configPath, err := defaultCLIConfigPath()
	if err != nil {
		return "", CLIContext{}, err
	}
	cfg, err := readCLIConfigFile(configPath)
	if err != nil {
		return "", CLIContext{}, err
	}

	contextName := strings.TrimSpace(name)
	if contextName == "" {
		contextName = strings.TrimSpace(cfg.CurrentContext)
	}
	if contextName == "" {
		return "", CLIContext{}, fmt.Errorf("CLI config has no current context")
	}

	ctx, ok := cfg.Contexts[contextName]
	if !ok {
		return "", CLIContext{}, fmt.Errorf("CLI context %q not found", contextName)
	}
	if strings.TrimSpace(ctx.ServerURL) == "" {
		return "", CLIContext{}, fmt.Errorf("CLI context %q has no server_url", contextName)
	}
	return contextName, normalizeCLIContextForRead(ctx), nil
}

func defaultCLIContextEntry() (string, CLIContext, error) {
	return "default", CLIContext{ServerURL: "http://localhost:8080"}, nil
}

func cliContextEnvOverrides() (CLIContext, bool) {
	serverURL := strings.TrimSpace(os.Getenv("IKET_SERVER_URL"))
	if serverURL == "" {
		return CLIContext{}, false
	}
	return normalizeCLIContextForRead(CLIContext{
		ServerURL:         serverURL,
		CertFile:          os.Getenv("IKET_CERT_FILE"),
		KeyFile:           os.Getenv("IKET_KEY_FILE"),
		CAFile:            os.Getenv("IKET_CA_FILE"),
		SkipVerify:        cliBoolEnv("IKET_SKIP_VERIFY"),
		InstanceID:        os.Getenv("IKET_INSTANCE_ID"),
		ServerFingerprint: os.Getenv("IKET_SERVER_FINGERPRINT"),
	}), true
}

func cliBoolEnv(key string) bool {
	value := strings.TrimSpace(os.Getenv(key))
	return value == "1" || strings.EqualFold(value, "true")
}

func currentCLIContextName() string {
	configPath, err := defaultCLIConfigPath()
	if err != nil {
		return "default"
	}
	cfg, err := readCLIConfigFile(configPath)
	if err != nil {
		return "default"
	}
	if len(cfg.Contexts) == 0 {
		return "default"
	}
	return strings.TrimSpace(cfg.CurrentContext)
}

// ListCLIContexts lists the configured CLI contexts in sorted name order.
func ListCLIContexts() (CLIContextList, error) {
	configPath, err := defaultCLIConfigPath()
	if err != nil {
		return CLIContextList{}, err
	}
	cfg, err := readCLIConfigFileWithCLIDefault(configPath)
	if err != nil {
		return CLIContextList{}, err
	}

	names := make([]string, 0, len(cfg.Contexts))
	for name := range cfg.Contexts {
		names = append(names, name)
	}
	sort.Strings(names)

	contexts := make([]CLIContextListItem, 0, len(names))
	for _, name := range names {
		contexts = append(contexts, CLIContextListItem{
			Name:    name,
			Context: normalizeCLIContextForRead(cfg.Contexts[name]),
			Active:  name == cfg.CurrentContext,
		})
	}
	return CLIContextList{
		CurrentContext: strings.TrimSpace(cfg.CurrentContext),
		Contexts:       contexts,
		ConfigPath:     configPath,
	}, nil
}

// SaveCLIContext writes a CLI context to ~/.iket/cli-config.yaml. Existing
// contexts are preserved, and replacement requires Overwrite.
func SaveCLIContext(req SaveCLIContextRequest) (SavedCLIContext, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return SavedCLIContext{}, fmt.Errorf("CLI context name is required")
	}
	ctx := normalizeCLIContextForSave(req.Context)
	if strings.TrimSpace(ctx.ServerURL) == "" {
		return SavedCLIContext{}, fmt.Errorf("CLI context %q has no server_url", name)
	}

	configPath, err := defaultCLIConfigPath()
	if err != nil {
		return SavedCLIContext{}, err
	}
	var saved SavedCLIContext
	if err := withCLIConfigLock(configPath, func() error {
		cfg, err := readCLIConfigFileForWrite(configPath)
		if err != nil {
			return err
		}
		if cfg.Contexts == nil {
			cfg.Contexts = make(map[string]CLIContext)
		}
		if _, exists := cfg.Contexts[name]; exists && !req.Overwrite {
			return fmt.Errorf("CLI context %q already exists", name)
		}
		cfg.Contexts[name] = ctx
		if req.Activate || strings.TrimSpace(cfg.CurrentContext) == "" || len(cfg.Contexts) == 1 {
			cfg.CurrentContext = name
		}

		if err := writeCLIConfigFile(configPath, cfg); err != nil {
			return err
		}
		saved = SavedCLIContext{
			Name:       name,
			Context:    ctx,
			ConfigPath: configPath,
		}
		return nil
	}); err != nil {
		return SavedCLIContext{}, err
	}
	return saved, nil
}

// UseCLIContext selects a configured CLI context as the current context.
func UseCLIContext(name string) (UsedCLIContext, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return UsedCLIContext{}, fmt.Errorf("CLI context name is required")
	}

	configPath, err := defaultCLIConfigPath()
	if err != nil {
		return UsedCLIContext{}, err
	}
	var used UsedCLIContext
	if err := withCLIConfigLock(configPath, func() error {
		cfg, err := readCLIConfigFileForWriteWithCLIDefault(configPath)
		if err != nil {
			return err
		}
		ctx, ok := cfg.Contexts[name]
		if !ok {
			return fmt.Errorf("CLI context %q not found", name)
		}
		cfg.CurrentContext = name
		if err := writeCLIConfigFile(configPath, cfg); err != nil {
			return err
		}
		used = UsedCLIContext{
			Name:       name,
			Context:    normalizeCLIContextForRead(ctx),
			ConfigPath: configPath,
		}
		return nil
	}); err != nil {
		return UsedCLIContext{}, err
	}
	return used, nil
}

// DeleteCLIContext removes a context from the CLI config. Certificate material
// is intentionally left untouched, matching the iket CLI behavior.
func DeleteCLIContext(name string) (DeletedCLIContext, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return DeletedCLIContext{}, fmt.Errorf("CLI context name is required")
	}

	configPath, err := defaultCLIConfigPath()
	if err != nil {
		return DeletedCLIContext{}, err
	}
	var deleted DeletedCLIContext
	if err := withCLIConfigLock(configPath, func() error {
		cfg, err := readCLIConfigFileForWriteWithCLIDefault(configPath)
		if err != nil {
			return err
		}
		ctx, ok := cfg.Contexts[name]
		if !ok {
			return fmt.Errorf("CLI context %q not found", name)
		}
		delete(cfg.Contexts, name)
		if cfg.CurrentContext == name {
			cfg.CurrentContext = firstSortedCLIContextName(cfg.Contexts)
		}
		if err := writeCLIConfigFile(configPath, cfg); err != nil {
			return err
		}
		deleted = DeletedCLIContext{
			Name:           name,
			Context:        normalizeCLIContextForRead(ctx),
			CurrentContext: strings.TrimSpace(cfg.CurrentContext),
			ConfigPath:     configPath,
		}
		return nil
	}); err != nil {
		return DeletedCLIContext{}, err
	}
	return deleted, nil
}

// InstallEnrolledCLIContext writes enrolled material and registers a CLI
// context that can be used by NewFromCLIContext or the iket CLI.
func InstallEnrolledCLIContext(req InstallEnrolledCLIContextRequest) (InstalledCLIContext, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return InstalledCLIContext{}, fmt.Errorf("CLI context name is required")
	}
	if !req.Overwrite {
		exists, err := cliContextExists(name)
		if err != nil {
			return InstalledCLIContext{}, err
		}
		if exists {
			return InstalledCLIContext{}, fmt.Errorf("CLI context %q already exists", name)
		}
	}

	dir := strings.TrimSpace(req.Dir)
	if dir == "" {
		defaultDir, err := defaultEnrolledCLIContextMaterialDir(name)
		if err != nil {
			return InstalledCLIContext{}, err
		}
		dir = defaultDir
	}
	files, err := WriteEnrolledClientMaterial(WriteEnrolledClientMaterialRequest{
		Material:                          req.Material,
		Dir:                               dir,
		Overwrite:                         req.Overwrite,
		AllowInsecureDirectoryPermissions: req.AllowInsecureDirectoryPermissions,
	})
	if err != nil {
		return InstalledCLIContext{}, err
	}

	ctx := CLIContext{
		ServerURL:         firstNonEmpty(req.ServerURL, req.Material.ServerURL),
		CAFile:            files.CAFile,
		CertFile:          files.CertFile,
		KeyFile:           files.KeyFile,
		SkipVerify:        req.SkipVerify,
		Strict:            req.Strict,
		InstanceID:        firstNonEmpty(req.Material.TrustMetadata.InstanceID, req.Material.Response.InstanceID),
		ServerFingerprint: firstNonEmpty(req.Material.TrustMetadata.ServerFingerprint, req.Material.Response.ServerFingerprint),
	}
	saved, err := SaveCLIContext(SaveCLIContextRequest{
		Name:      name,
		Context:   ctx,
		Activate:  req.Activate,
		Overwrite: req.Overwrite,
	})
	if err != nil {
		if !req.Overwrite {
			if cleanupErr := cleanupEnrolledClientMaterialFiles(files); cleanupErr != nil {
				return InstalledCLIContext{}, fmt.Errorf("save CLI context: %w; cleanup enrolled client material: %v", err, cleanupErr)
			}
		}
		return InstalledCLIContext{}, err
	}
	return InstalledCLIContext{
		Name:       saved.Name,
		Context:    saved.Context,
		Files:      files,
		ConfigPath: saved.ConfigPath,
	}, nil
}

func defaultCLIConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".iket", "cli-config.yaml"), nil
}

func readCLIConfigFile(path string) (cliConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return cliConfig{}, fmt.Errorf("read CLI config %s: %w", path, err)
	}
	return parseCLIConfigFile(path, data)
}

func readCLIConfigFileForWrite(path string) (cliConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cliConfig{Contexts: make(map[string]CLIContext)}, nil
		}
		return cliConfig{}, fmt.Errorf("read CLI config %s: %w", path, err)
	}
	return parseCLIConfigFile(path, data)
}

func readCLIConfigFileWithCLIDefault(path string) (cliConfig, error) {
	cfg, err := readCLIConfigFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg = cliConfig{Contexts: make(map[string]CLIContext)}
		} else {
			return cliConfig{}, err
		}
	}
	ensureCLIConfigDefaultContext(&cfg)
	return cfg, nil
}

func readCLIConfigFileForWriteWithCLIDefault(path string) (cliConfig, error) {
	cfg, err := readCLIConfigFileForWrite(path)
	if err != nil {
		return cliConfig{}, err
	}
	ensureCLIConfigDefaultContext(&cfg)
	return cfg, nil
}

func ensureCLIConfigDefaultContext(cfg *cliConfig) {
	if cfg == nil {
		return
	}
	if cfg.Contexts == nil {
		cfg.Contexts = make(map[string]CLIContext)
	}
	if len(cfg.Contexts) > 0 {
		return
	}
	name, ctx, _ := defaultCLIContextEntry()
	cfg.Contexts[name] = ctx
	cfg.CurrentContext = name
}

func parseCLIConfigFile(path string, data []byte) (cliConfig, error) {
	var cfg cliConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cliConfig{}, fmt.Errorf("parse CLI config %s: %w", path, err)
	}
	normalizeLegacyCLIConfig(&cfg)
	if cfg.Contexts == nil {
		cfg.Contexts = make(map[string]CLIContext)
	}
	return cfg, nil
}

func normalizeLegacyCLIConfig(cfg *cliConfig) {
	if cfg == nil {
		return
	}
	if len(cfg.Contexts) == 0 && strings.TrimSpace(cfg.ServerURL) != "" {
		cfg.Contexts = map[string]CLIContext{
			"default": {
				ServerURL:  cfg.ServerURL,
				CertFile:   cfg.CertFile,
				KeyFile:    cfg.KeyFile,
				CAFile:     cfg.CAFile,
				SkipVerify: cfg.SkipVerify,
			},
		}
		cfg.CurrentContext = "default"
		cfg.ServerURL = ""
		cfg.CertFile = ""
		cfg.KeyFile = ""
		cfg.CAFile = ""
		cfg.SkipVerify = false
	}
}

func writeCLIConfigFile(path string, cfg cliConfig) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return writeFileAtomically(path, data, 0600, true)
}

func withCLIConfigLock(configPath string, fn func() error) error {
	dir := filepath.Dir(configPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lockPath := configPath + ".lock"
	deadline := time.Now().Add(cliConfigLockTimeout)
	for {
		lockFile, err := os.OpenFile(lockPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			token := newCLIConfigLockToken()
			if _, err := fmt.Fprintf(lockFile, "token: %s\npid: %d\ncreated_at: %s\n", token, os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				_ = lockFile.Close()
				_ = os.Remove(lockPath)
				return err
			}
			if err := lockFile.Close(); err != nil {
				_ = os.Remove(lockPath)
				return err
			}
			defer removeOwnedCLIConfigLock(lockPath, token)
			return fn()
		}
		if !os.IsExist(err) {
			return err
		}
		now := time.Now()
		removed, err := removeStaleCLIConfigLock(lockPath, now)
		if err != nil {
			return err
		}
		if removed {
			continue
		}
		if now.After(deadline) {
			return fmt.Errorf("timed out waiting for CLI config lock %s", lockPath)
		}
		time.Sleep(cliConfigLockPollInterval)
	}
}

func newCLIConfigLockToken() string {
	return fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UTC().UnixNano())
}

func removeOwnedCLIConfigLock(lockPath, token string) {
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return
	}
	if !strings.Contains(string(data), "token: "+token+"\n") {
		return
	}
	_ = os.Remove(lockPath)
}

func removeStaleCLIConfigLock(lockPath string, now time.Time) (bool, error) {
	if cliConfigLockStaleAfter <= 0 {
		return false, nil
	}
	info, err := os.Lstat(lockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("CLI config lock %s is a symlink", lockPath)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("CLI config lock %s is not a regular file", lockPath)
	}
	if now.Sub(info.ModTime()) < cliConfigLockStaleAfter {
		return false, nil
	}
	if err := os.Remove(lockPath); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func normalizeCLIContextForSave(ctx CLIContext) CLIContext {
	ctx.ServerURL = strings.TrimSpace(ctx.ServerURL)
	ctx.CAFile = strings.TrimSpace(ctx.CAFile)
	ctx.CertFile = strings.TrimSpace(ctx.CertFile)
	ctx.KeyFile = strings.TrimSpace(ctx.KeyFile)
	ctx.InstanceID = strings.TrimSpace(ctx.InstanceID)
	ctx.ServerFingerprint = normalizeFingerprint(ctx.ServerFingerprint)
	return ctx
}

func normalizeCLIContextForRead(ctx CLIContext) CLIContext {
	ctx = normalizeCLIContextForSave(ctx)
	ctx.CAFile = expandPath(ctx.CAFile)
	ctx.CertFile = expandPath(ctx.CertFile)
	ctx.KeyFile = expandPath(ctx.KeyFile)
	return ctx
}

func firstSortedCLIContextName(contexts map[string]CLIContext) string {
	if len(contexts) == 0 {
		return ""
	}
	names := make([]string, 0, len(contexts))
	for name := range contexts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names[0]
}

func cliContextExists(name string) (bool, error) {
	configPath, err := defaultCLIConfigPath()
	if err != nil {
		return false, err
	}
	cfg, err := readCLIConfigFileForWrite(configPath)
	if err != nil {
		return false, err
	}
	_, exists := cfg.Contexts[name]
	return exists, nil
}

func defaultEnrolledCLIContextMaterialDir(name string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".iket", "certs", "contexts", sanitizedCLIContextName(name)), nil
}

func cleanupEnrolledClientMaterialFiles(files EnrolledClientMaterialFiles) error {
	var firstErr error
	for _, path := range []string{files.KeyFile, files.CertFile, files.CAFile} {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	if strings.TrimSpace(files.Dir) != "" {
		if err := os.Remove(files.Dir); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func sanitizedCLIContextName(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return "default"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "default"
	}
	return out
}
