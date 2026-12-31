package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

func TestUpdateCLIConfigSerializesConcurrentMutations(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := saveCLIConfig(&CLIConfig{CurrentContext: "default", Contexts: map[string]Context{
		"default": {ServerURL: "https://gateway.example"},
	}}); err != nil {
		t.Fatal(err)
	}

	const writers = 24
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			name := fmt.Sprintf("context-%02d", index)
			errs <- updateCLIConfig(func(cfg *CLIConfig) error {
				cfg.Contexts[name] = Context{ServerURL: "https://" + name + ".example"}
				return nil
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	cfg, err := loadCLIConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(cfg.Contexts), writers+1; got != want {
		t.Fatalf("context count = %d, want %d; concurrent updates were lost", got, want)
	}
	lockPath := filepath.Join(home, ".iket", "cli-config.yaml.lock")
	info, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("lock file mode = %04o, want 0600", got)
	}
}

func TestWithCLIConfigLockRejectsSymlinkedLockFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".iket")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.lock")
	if err := os.WriteFile(outside, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(configDir, "cli-config.yaml.lock")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := withCLIConfigLock(func() error { return nil }); err == nil {
		t.Fatal("expected symlinked lock file to be rejected")
	}
}

func TestCLIConfigLockSubprocessHelper(t *testing.T) {
	if os.Getenv("IKET_CONFIG_LOCK_HELPER") != "1" {
		return
	}
	name := os.Getenv("IKET_CONFIG_LOCK_CONTEXT")
	if name == "" {
		t.Fatal("missing helper context name")
	}
	if err := updateCLIConfig(func(cfg *CLIConfig) error {
		cfg.Contexts[name] = Context{ServerURL: "https://" + name + ".example"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateCLIConfigSerializesSeparateProcesses(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := saveCLIConfig(&CLIConfig{CurrentContext: "default", Contexts: map[string]Context{
		"default": {ServerURL: "https://gateway.example"},
	}}); err != nil {
		t.Fatal(err)
	}

	const writers = 8
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			name := fmt.Sprintf("process-%02d", index)
			cmd := exec.Command(os.Args[0], "-test.run=^TestCLIConfigLockSubprocessHelper$")
			cmd.Env = append(os.Environ(),
				"IKET_CONFIG_LOCK_HELPER=1",
				"IKET_CONFIG_LOCK_CONTEXT="+name,
			)
			errs <- cmd.Run()
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(cfg.Contexts), writers+1; got != want {
		t.Fatalf("context count = %d, want %d; separate-process updates were lost", got, want)
	}
}
