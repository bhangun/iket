package api_client

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	defaultEnrollmentCAFileName   = "ca.crt"
	defaultEnrollmentCertFileName = "client.crt"
	defaultEnrollmentKeyFileName  = "client.key"
)

// WriteEnrolledClientMaterialRequest configures secure persistence for
// material returned by EnrollWithTokenBundle or EnrollFromTokenBundleFile.
type WriteEnrolledClientMaterialRequest struct {
	Material EnrolledClientMaterial
	Dir      string

	CAFileName   string
	CertFileName string
	KeyFileName  string

	// Overwrite must be set when replacing existing files.
	Overwrite bool
	// AllowInsecureDirectoryPermissions prevents the SDK from tightening or
	// rejecting group/world-accessible material directories.
	AllowInsecureDirectoryPermissions bool
}

// EnrolledClientMaterialFiles contains the filesystem paths written for an
// enrolled client identity.
type EnrolledClientMaterialFiles struct {
	Dir      string
	CAFile   string
	CertFile string
	KeyFile  string
}

// WriteEnrolledClientMaterial writes enrolled client material to disk using
// strict defaults: material directories are 0700, client keys are 0600, and
// existing files are not overwritten unless explicitly requested.
func WriteEnrolledClientMaterial(req WriteEnrolledClientMaterialRequest) (EnrolledClientMaterialFiles, error) {
	if strings.TrimSpace(req.Material.CAPEM) == "" {
		return EnrolledClientMaterialFiles{}, fmt.Errorf("enrolled client material ca_pem is required")
	}
	if strings.TrimSpace(req.Material.CertPEM) == "" {
		return EnrolledClientMaterialFiles{}, fmt.Errorf("enrolled client material cert_pem is required")
	}
	if strings.TrimSpace(req.Material.KeyPEM) == "" {
		return EnrolledClientMaterialFiles{}, fmt.Errorf("enrolled client material key_pem is required")
	}

	dir, err := prepareEnrollmentMaterialDir(req.Dir, req.AllowInsecureDirectoryPermissions)
	if err != nil {
		return EnrolledClientMaterialFiles{}, err
	}
	caName, err := enrollmentMaterialFileName(req.CAFileName, defaultEnrollmentCAFileName, "CA certificate")
	if err != nil {
		return EnrolledClientMaterialFiles{}, err
	}
	certName, err := enrollmentMaterialFileName(req.CertFileName, defaultEnrollmentCertFileName, "client certificate")
	if err != nil {
		return EnrolledClientMaterialFiles{}, err
	}
	keyName, err := enrollmentMaterialFileName(req.KeyFileName, defaultEnrollmentKeyFileName, "client key")
	if err != nil {
		return EnrolledClientMaterialFiles{}, err
	}

	files := EnrolledClientMaterialFiles{
		Dir:      dir,
		CAFile:   filepath.Join(dir, caName),
		CertFile: filepath.Join(dir, certName),
		KeyFile:  filepath.Join(dir, keyName),
	}
	targets := []enrollmentMaterialTarget{
		{label: "CA certificate", path: files.CAFile, data: req.Material.CAPEM, mode: 0644},
		{label: "client certificate", path: files.CertFile, data: req.Material.CertPEM, mode: 0644},
		{label: "client key", path: files.KeyFile, data: req.Material.KeyPEM, mode: 0600},
	}
	for _, target := range targets {
		if err := validateEnrollmentMaterialDestination(target.path, req.Overwrite); err != nil {
			return EnrolledClientMaterialFiles{}, fmt.Errorf("%s destination: %w", target.label, err)
		}
	}
	for _, target := range targets {
		if err := writeEnrollmentMaterialFile(target, req.Overwrite); err != nil {
			return EnrolledClientMaterialFiles{}, fmt.Errorf("write %s: %w", target.label, err)
		}
	}
	return files, nil
}

type enrollmentMaterialTarget struct {
	label string
	path  string
	data  string
	mode  os.FileMode
}

func prepareEnrollmentMaterialDir(path string, allowInsecure bool) (string, error) {
	dir := expandPath(strings.TrimSpace(path))
	if dir == "" {
		return "", fmt.Errorf("enrolled client material directory is required")
	}
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create enrolled client material directory: %w", err)
	}
	linkInfo, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("enrolled client material directory %s is a symlink", dir)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("enrolled client material path %s is not a directory", dir)
	}
	if allowInsecure || runtime.GOOS == "windows" {
		return dir, nil
	}
	if info.Mode().Perm()&0077 != 0 {
		if err := os.Chmod(dir, 0700); err != nil {
			return "", fmt.Errorf("secure enrolled client material directory permissions: %w", err)
		}
		info, err = os.Stat(dir)
		if err != nil {
			return "", err
		}
	}
	if permissions := info.Mode().Perm(); permissions&0077 != 0 {
		return "", fmt.Errorf("enrolled client material directory %s has insecure permissions %04o; expected 0700 or stricter", dir, permissions)
	}
	return dir, nil
}

func enrollmentMaterialFileName(value, defaultName, label string) (string, error) {
	name := strings.TrimSpace(value)
	if name == "" {
		return defaultName, nil
	}
	if name == "." || name == ".." || filepath.IsAbs(name) || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("%s file name must not include a path", label)
	}
	return name, nil
}

func validateEnrollmentMaterialDestination(path string, overwrite bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", path)
	}
	if !overwrite {
		return fmt.Errorf("%s already exists", path)
	}
	return nil
}

func writeEnrollmentMaterialFile(target enrollmentMaterialTarget, overwrite bool) error {
	return writeFileAtomically(target.path, []byte(target.data), target.mode, overwrite)
}

func writeFileAtomically(path string, data []byte, mode os.FileMode, overwrite bool) error {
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

	if err := tmp.Chmod(mode); err != nil {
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
	if !overwrite {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	removeTmp = false
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	syncParentDir(path)
	return nil
}

func syncParentDir(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return
	}
	defer dir.Close()
	_ = dir.Sync()
}
