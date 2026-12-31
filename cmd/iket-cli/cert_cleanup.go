package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

type certificateGenerationCleanupItem struct {
	Name       string
	Directory  string
	ModTime    time.Time
	Valid      bool
	Referenced []string
	Action     string
	Reason     string
}

func initContextCertificateCleanupCmd(contextCmd *cobra.Command) {
	var apply bool
	var keepLast int

	cleanupCmd := &cobra.Command{
		Use:   "cert-cleanup [name]",
		Short: "Preview or remove unreferenced managed certificate generations",
		Long: "Preview cleanup by default. Pass --apply to remove eligible generations. All generations referenced by any saved context are protected, and the newest valid unreferenced generations are retained for rollback.",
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
			if _, ok := cfg.Contexts[name]; !ok {
				return fmt.Errorf("context %q not found", name)
			}
			if keepLast < 1 {
				return fmt.Errorf("--keep-last must be at least 1 to preserve a rollback generation")
			}

			plan, err := planManagedCertificateCleanup(name, cfg, keepLast, time.Now())
			if err != nil {
				return err
			}
			if !apply || dryRun {
				writeCertificateCleanupPlan(cmd, plan, false)
				fmt.Fprintln(cmd.OutOrStdout(), "Dry run only; no files were changed. Re-run with --apply (without --dry-run) to remove eligible generations.")
				return nil
			}

			removed, err := applyManagedCertificateCleanup(name, plan)
			writeCertificateCleanupPlan(cmd, plan, false)
			fmt.Fprintf(cmd.OutOrStdout(), "Removed %d managed certificate generation(s).\n", removed)
			return err
		},
	}
	cleanupCmd.Flags().BoolVar(&apply, "apply", false, "perform deletion (default is dry-run)")
	cleanupCmd.Flags().IntVar(&keepLast, "keep-last", 1, "retain at least this many newest valid unreferenced generations for rollback")
	contextCmd.AddCommand(cleanupCmd)
}

func managedCertificateCleanupRoot(contextName string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	baseDir, err := managedCertDirForContext(contextName)
	if err != nil {
		return "", err
	}
	// Check every managed path component, not only the final generation root:
	// a symlink in .iket/certs/contexts would otherwise redirect cleanup.
	components := []string{home, filepath.Join(home, ".iket"), filepath.Join(home, ".iket", "certs"), filepath.Join(home, ".iket", "certs", "contexts"), baseDir}
	for _, path := range components {
		info, statErr := os.Lstat(path)
		if os.IsNotExist(statErr) {
			break
		}
		if statErr != nil {
			return "", fmt.Errorf("inspect managed certificate path %s: %w", path, statErr)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("managed certificate path %s is not a real directory", path)
		}
	}
	return baseDir, nil
}

func planManagedCertificateCleanup(contextName string, cfg *CLIConfig, keepLast int, now time.Time) ([]certificateGenerationCleanupItem, error) {
	if cfg == nil {
		return nil, fmt.Errorf("CLI configuration is required")
	}
	if keepLast < 1 {
		return nil, fmt.Errorf("keep-last must be at least 1")
	}
	baseDir, err := managedCertificateCleanupRoot(contextName)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(baseDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect managed certificate directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("managed certificate directory is not a real directory")
	}
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil, fmt.Errorf("read managed certificate directory: %w", err)
	}

	items := make([]certificateGenerationCleanupItem, 0, len(entries))
	validUnreferenced := make([]int, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !managedGenerationNamePattern.MatchString(name) {
			continue
		}
		dir := filepath.Join(baseDir, name)
		item := certificateGenerationCleanupItem{Name: name, Directory: dir, Action: "protected"}
		generationInfo, statErr := os.Lstat(dir)
		if statErr != nil {
			item.Reason = "cannot inspect generation directory"
		} else if !generationInfo.IsDir() || generationInfo.Mode()&os.ModeSymlink != 0 {
			item.Reason = "not a regular generation directory"
		} else {
			item.ModTime = generationInfo.ModTime()
			item.Referenced = contextsReferencingGeneration(cfg, dir)
			switch {
			case len(item.Referenced) > 0:
				item.Reason = "referenced by context(s): " + strings.Join(item.Referenced, ", ")
			case validateManagedGenerationFiles(managedGenerationContext(dir)) != nil:
				item.Action = "delete"
				item.Reason = "unreferenced; generation files are invalid"
			case validateManagedClientIdentity(managedGenerationContext(dir), now) != nil:
				item.Action = "delete"
				item.Reason = "unreferenced; client identity is invalid or expired"
			default:
				item.Valid = true
				item.Action = "retain"
				item.Reason = "valid rollback generation"
				validUnreferenced = append(validUnreferenced, len(items))
			}
		}
		items = append(items, item)
	}

	sort.Slice(validUnreferenced, func(i, j int) bool {
		left, right := items[validUnreferenced[i]], items[validUnreferenced[j]]
		if left.ModTime.Equal(right.ModTime) {
			return left.Name > right.Name
		}
		return left.ModTime.After(right.ModTime)
	})
	for i := keepLast; i < len(validUnreferenced); i++ {
		item := &items[validUnreferenced[i]]
		item.Action = "delete"
		item.Reason = "older than retained rollback generations"
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	return items, nil
}

func applyManagedCertificateCleanup(contextName string, plan []certificateGenerationCleanupItem) (int, error) {
	baseDir, err := managedCertificateCleanupRoot(contextName)
	if err != nil {
		return 0, err
	}
	info, err := os.Lstat(baseDir)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("inspect managed certificate directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("managed certificate directory changed or is not a real directory")
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return 0, fmt.Errorf("open managed certificate directory: %w", err)
	}
	defer root.Close()

	removed := 0
	var failures []string
	for _, item := range plan {
		if item.Action != "delete" {
			continue
		}
		// Re-read every saved context immediately before deletion so a context
		// created or updated after planning is less likely to lose its identity.
		current, err := loadCLIConfig()
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: reload CLI config: %v", item.Name, err))
			continue
		}
		dir := filepath.Join(baseDir, item.Name)
		if refs := contextsReferencingGeneration(current, dir); len(refs) > 0 {
			failures = append(failures, fmt.Sprintf("%s: became referenced by %s; skipped", item.Name, strings.Join(refs, ", ")))
			continue
		}
		entryInfo, err := root.Lstat(item.Name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: inspect before deletion: %v", item.Name, err))
			continue
		}
		if !entryInfo.IsDir() || entryInfo.Mode()&os.ModeSymlink != 0 {
			failures = append(failures, fmt.Sprintf("%s: changed to a non-directory or symlink; skipped", item.Name))
			continue
		}
		if err := root.RemoveAll(item.Name); err != nil {
			failures = append(failures, fmt.Sprintf("%s: delete: %v", item.Name, err))
			continue
		}
		removed++
	}
	if len(failures) > 0 {
		return removed, fmt.Errorf("certificate cleanup incomplete: %s", strings.Join(failures, "; "))
	}
	return removed, nil
}

func writeCertificateCleanupPlan(cmd *cobra.Command, plan []certificateGenerationCleanupItem, applied bool) {
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "GENERATION\tACTION\tREASON")
	for _, item := range plan {
		action := item.Action
		if applied && action == "delete" {
			action = "deleted"
		}
		fmt.Fprintf(out, "%s\t%s\t%s\n", item.Name, action, item.Reason)
	}
	if len(plan) == 0 {
		fmt.Fprintln(out, "No managed certificate generations found.")
	}
}
