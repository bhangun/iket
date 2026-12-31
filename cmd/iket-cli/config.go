package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	cliConfigLockTimeout      = 5 * time.Second
	cliConfigLockPollInterval = 25 * time.Millisecond
	cliConfigLockStaleAfter   = 30 * time.Second
)

type Context struct {
	ServerURL         string `yaml:"server_url"`
	CertFile          string `yaml:"cert_file"`
	KeyFile           string `yaml:"key_file"`
	CAFile            string `yaml:"ca_file"`
	SkipVerify        bool   `yaml:"skip_verify"`
	Strict            bool   `yaml:"strict"`
	InstanceID        string `yaml:"instance_id,omitempty"`
	ServerFingerprint string `yaml:"server_fingerprint,omitempty"`
}

type CLIConfig struct {
	CurrentContext string             `yaml:"current_context"`
	Contexts       map[string]Context `yaml:"contexts"`

	// Legacy fields for backward compatibility
	ServerURL  string `yaml:"server_url,omitempty"`
	CertFile   string `yaml:"cert_file,omitempty"`
	KeyFile    string `yaml:"key_file,omitempty"`
	CAFile     string `yaml:"ca_file,omitempty"`
	SkipVerify bool   `yaml:"skip_verify,omitempty"`
}

func loadCLIConfig() (*CLIConfig, error) {
	cfg := &CLIConfig{
		Contexts: make(map[string]Context),
	}

	home, err := os.UserHomeDir()
	if err == nil {
		configPath := filepath.Join(home, ".iket", "cli-config.yaml")
		data, err := os.ReadFile(configPath)
		if err == nil {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("failed to parse config: %w", err)
			}
		}
	}

	// Migration logic: if legacy fields are present and no contexts exist, create a 'default' context
	if cfg.ServerURL != "" && len(cfg.Contexts) == 0 {
		cfg.Contexts["default"] = Context{
			ServerURL:  cfg.ServerURL,
			CertFile:   cfg.CertFile,
			KeyFile:    cfg.KeyFile,
			CAFile:     cfg.CAFile,
			SkipVerify: cfg.SkipVerify,
		}
		cfg.CurrentContext = "default"
		// Clear legacy fields
		cfg.ServerURL = ""
		cfg.CertFile = ""
		cfg.KeyFile = ""
		cfg.CAFile = ""
		cfg.SkipVerify = false
	}

	// Ensure at least a default context exists if empty
	if len(cfg.Contexts) == 0 {
		cfg.Contexts["default"] = Context{
			ServerURL: "http://localhost:8080",
		}
		cfg.CurrentContext = "default"
	}

	return cfg, nil
}

func (c *CLIConfig) GetCurrentContext() Context {
	// Environment variables always take precedence
	envCtx := Context{
		ServerURL:         os.Getenv("IKET_SERVER_URL"),
		CertFile:          os.Getenv("IKET_CERT_FILE"),
		KeyFile:           os.Getenv("IKET_KEY_FILE"),
		CAFile:            os.Getenv("IKET_CA_FILE"),
		SkipVerify:        os.Getenv("IKET_SKIP_VERIFY") == "true" || os.Getenv("IKET_SKIP_VERIFY") == "1",
		InstanceID:        os.Getenv("IKET_INSTANCE_ID"),
		ServerFingerprint: os.Getenv("IKET_SERVER_FINGERPRINT"),
	}

	if envCtx.ServerURL != "" {
		return envCtx
	}

	if ctx, ok := c.Contexts[c.CurrentContext]; ok {
		return ctx
	}

	// Fallback to first available context or default
	for _, ctx := range c.Contexts {
		return ctx
	}

	return Context{ServerURL: "http://localhost:8080"}
}

func saveCLIConfig(cfg *CLIConfig) error {
	configPath, err := cliConfigPath()
	if err != nil {
		return err
	}
	return withCLIConfigLock(configPath, func() error {
		return saveCLIConfigUnlocked(configPath, cfg)
	})
}

func updateCLIConfig(mutator func(*CLIConfig) error) error {
	configPath, err := cliConfigPath()
	if err != nil {
		return err
	}
	return withCLIConfigLock(configPath, func() error {
		cfg, err := loadCLIConfig()
		if err != nil {
			return err
		}
		if err := mutator(cfg); err != nil {
			return err
		}
		return saveCLIConfigUnlocked(configPath, cfg)
	})
}

func cliConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".iket", "cli-config.yaml"), nil
}

func saveCLIConfigUnlocked(configPath string, cfg *CLIConfig) error {
	configDir := filepath.Dir(configPath)
	if err := os.MkdirAll(configDir, 0700); err != nil {
		return err
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}

	return writeCLIConfigFileAtomically(configPath, data)
}

func withCLIConfigLock(configPath string, fn func() error) error {
	configDir := filepath.Dir(configPath)
	if err := os.MkdirAll(configDir, 0700); err != nil {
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

func writeCLIConfigFileAtomically(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	removeTmp = false
	return os.Chmod(path, 0600)
}
