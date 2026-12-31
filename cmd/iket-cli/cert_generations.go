package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

var managedGenerationNamePattern = regexp.MustCompile(`^v-[a-f0-9]{32}$`)

type managedCertificateGeneration struct {
	Name       string
	Directory  string
	Valid      bool
	Status     string
	NotAfter   time.Time
	Subject    string
	Active     bool
	Referenced []string
}

func initContextCertificateGenerationCmd(contextCmd *cobra.Command) {
	generationsCmd := &cobra.Command{
		Use:   "cert-generations [name]",
		Short: "List managed certificate generations and their context references",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadCLIConfig()
			if err != nil {
				return err
			}
			name := cfg.CurrentContext
			if len(args) == 1 {
				name = args[0]
			}
			_, ok := cfg.Contexts[name]
			if !ok {
				return fmt.Errorf("context %q not found", name)
			}
			generations, err := listManagedCertificateGenerations(name, cfg, time.Now())
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "GENERATION\tSTATUS\tACTIVE\tNOT AFTER\tREFERENCED BY\tSUBJECT")
			for _, generation := range generations {
				active := ""
				if generation.Active {
					active = "*"
				}
				references := strings.Join(generation.Referenced, ",")
				if references == "" {
					references = "-"
				}
				notAfter := "-"
				if !generation.NotAfter.IsZero() {
					notAfter = generation.NotAfter.Format(time.RFC3339)
				}
				subject := generation.Subject
				if subject == "" {
					subject = "-"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", generation.Name, generation.Status, active, notAfter, references, subject)
			}
			if err := w.Flush(); err != nil {
				return err
			}
			if len(generations) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "No managed certificate generations found for context %q.\n", name)
			}
			return nil
		},
	}

	rollbackCmd := &cobra.Command{
		Use:   "cert-rollback [name] [generation]",
		Short: "Validate and activate a retained managed certificate generation",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, generation := args[0], args[1]
			cfg, err := loadCLIConfig()
			if err != nil {
				return err
			}
			original, ok := cfg.Contexts[name]
			if !ok {
				return fmt.Errorf("context %q not found", name)
			}
			if err := rollbackManagedContextGeneration(cfg, name, generation, verifyCLIContext); err != nil {
				return err
			}
			candidate := cfg.Contexts[name]
			if err := updateCLIConfig(func(current *CLIConfig) error {
				latest, exists := current.Contexts[name]
				if !exists {
					return fmt.Errorf("context %q was removed while certificate rollback was being verified", name)
				}
				if latest.ServerURL != original.ServerURL || latest.SkipVerify != original.SkipVerify || latest.CAFile != original.CAFile || latest.CertFile != original.CertFile || latest.KeyFile != original.KeyFile {
					return fmt.Errorf("context %q certificate identity changed during rollback verification; retry the command", name)
				}
				latest.CAFile = candidate.CAFile
				latest.CertFile = candidate.CertFile
				latest.KeyFile = candidate.KeyFile
				current.Contexts[name] = latest
				return nil
			}); err != nil {
				return fmt.Errorf("certificate generation verified but context configuration could not be saved: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Rolled context %q back to certificate generation %s.\n", name, generation)
			return nil
		},
	}

	contextCmd.AddCommand(generationsCmd, rollbackCmd)
}

func listManagedCertificateGenerations(name string, cfg *CLIConfig, now time.Time) ([]managedCertificateGeneration, error) {
	baseDir, err := managedCertDirForContext(name)
	if err != nil {
		return nil, err
	}
	if err := validateManagedCertDirectory(baseDir); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(baseDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read managed certificate generations: %w", err)
	}

	generations := make([]managedCertificateGeneration, 0, len(entries))
	for _, entry := range entries {
		generationName := entry.Name()
		if !managedGenerationNamePattern.MatchString(generationName) {
			continue
		}
		generationDir := filepath.Join(baseDir, generationName)
		item := managedCertificateGeneration{Name: generationName, Directory: generationDir, Status: "invalid"}
		info, err := os.Lstat(generationDir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			item.Status = "invalid-directory"
		} else {
			generationContext := managedGenerationContext(generationDir)
			if err := validateManagedGenerationFiles(generationContext); err != nil {
				item.Status = "invalid"
			} else if err := validateManagedClientIdentity(generationContext, now); err != nil {
				item.Status = "invalid"
			} else {
				cert, certErr := readCertificateFile(generationContext.CertFile)
				if certErr != nil {
					item.Status = "invalid"
				} else {
					item.Valid = true
					item.Status = certificateHealthFor("Client", cert, now).Status
					item.NotAfter = cert.NotAfter
					item.Subject = cert.Subject.String()
				}
			}
		}
		item.Referenced = contextsReferencingGeneration(cfg, generationDir)
		for _, reference := range item.Referenced {
			if reference == name {
				item.Active = true
				break
			}
		}
		generations = append(generations, item)
	}
	sort.Slice(generations, func(i, j int) bool {
		return generations[i].Name < generations[j].Name
	})
	return generations, nil
}

func rollbackManagedContextGeneration(cfg *CLIConfig, contextName, generationName string, verify func(Context) error) error {
	if cfg == nil {
		return fmt.Errorf("CLI configuration is required")
	}
	if verify == nil {
		return fmt.Errorf("gateway verification function is required")
	}
	current, ok := cfg.Contexts[contextName]
	if !ok {
		return fmt.Errorf("context %q not found", contextName)
	}
	if !managedGenerationNamePattern.MatchString(generationName) {
		return fmt.Errorf("invalid certificate generation %q", generationName)
	}
	baseDir, err := managedCertDirForContext(contextName)
	if err != nil {
		return err
	}
	if err := validateManagedCertDirectory(baseDir); err != nil {
		return fmt.Errorf("managed certificate storage path is unsafe: %w", err)
	}
	generationDir := filepath.Join(baseDir, generationName)
	info, err := os.Lstat(generationDir)
	if err != nil {
		return fmt.Errorf("inspect certificate generation %s: %w", generationName, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("certificate generation %s is not a regular directory", generationName)
	}
	target := managedGenerationContext(generationDir)
	if err := validateManagedGenerationFiles(target); err != nil {
		return fmt.Errorf("certificate generation %s failed file safety checks: %w", generationName, err)
	}
	if err := validateManagedClientIdentity(target, time.Now()); err != nil {
		return fmt.Errorf("certificate generation %s failed local validation: %w", generationName, err)
	}
	candidate := current
	candidate.CAFile = target.CAFile
	candidate.CertFile = target.CertFile
	candidate.KeyFile = target.KeyFile
	if err := verify(candidate); err != nil {
		return fmt.Errorf("certificate generation %s could not authenticate to the gateway; context was not changed: %w", generationName, err)
	}
	cfg.Contexts[contextName] = candidate
	return nil
}

func managedGenerationContext(directory string) Context {
	return Context{
		CAFile:   filepath.Join(directory, "ca.crt"),
		CertFile: filepath.Join(directory, "client.crt"),
		KeyFile:  filepath.Join(directory, "client.key"),
	}
}

func contextsReferencingGeneration(cfg *CLIConfig, generationDir string) []string {
	if cfg == nil {
		return nil
	}
	references := make([]string, 0)
	for name, ctx := range cfg.Contexts {
		for _, path := range []string{ctx.CAFile, ctx.CertFile, ctx.KeyFile} {
			if path == "" {
				continue
			}
			absolute, err := filepath.Abs(path)
			if err != nil {
				continue
			}
			relative, err := filepath.Rel(generationDir, absolute)
			if err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
				references = append(references, name)
				break
			}
		}
	}
	sort.Strings(references)
	return references
}

func validateManagedGenerationFiles(ctx Context) error {
	for _, item := range []struct {
		name string
		path string
		key  bool
	}{
		{name: "CA certificate", path: ctx.CAFile},
		{name: "client certificate", path: ctx.CertFile},
		{name: "client private key", path: ctx.KeyFile, key: true},
	} {
		info, err := os.Lstat(item.path)
		if err != nil {
			return fmt.Errorf("inspect %s: %w", item.name, err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is not a regular file", item.name)
		}
		if item.key && info.Mode().Perm() != 0600 {
			return fmt.Errorf("client private key permissions are %04o; expected 0600", info.Mode().Perm())
		}
	}
	return nil
}
