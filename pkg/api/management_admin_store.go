package api

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var errInvalidAdminRecordID = errors.New("invalid admin record id")
var errUnsafeAdminRecordFile = errors.New("unsafe admin record file")
var errUnsafeAdminCollectionDir = errors.New("unsafe admin collection directory")
var errInvalidAdminCollection = errors.New("invalid admin collection")
var errAdminRecordLockBusy = errors.New("admin record lock busy")

const (
	adminRecordLockAcquireTimeout = 2 * time.Second
	adminRecordLockRetryInterval  = 25 * time.Millisecond
	adminRecordLockStaleAfter     = 30 * time.Second
)

type AdminCollection string

const (
	AdminCollectionCertificates                     AdminCollection = "certificates"
	AdminCollectionBackups                          AdminCollection = "backups"
	AdminCollectionEnrollmentTokens                 AdminCollection = "enrollment-tokens"
	AdminCollectionInstanceIdentity                 AdminCollection = "instance-identity"
	AdminCollectionRevisions                        AdminCollection = "revisions"
	AdminCollectionProposals                        AdminCollection = "proposals"
	AdminCollectionNotificationDeliveries           AdminCollection = "notification-deliveries"
	AdminCollectionNotificationState                AdminCollection = "notification-state"
	AdminCollectionPolicyIncidents                  AdminCollection = "policy-incidents"
	AdminCollectionPolicyIncidentHistory            AdminCollection = "policy-incident-history"
	AdminCollectionPolicyIncidentHistoryCheckpoints AdminCollection = "policy-incident-history-checkpoints"
)

type AdminRecordInfo struct {
	ID      string
	Name    string
	Size    int64
	ModTime time.Time
}

// AdminStore abstracts management-side artifact persistence. The community
// default is file-backed, while enterprise builds can provide database,
// object-storage, or encrypted implementations behind the same contract.
type AdminStore interface {
	WriteJSONRecord(collection AdminCollection, id string, value interface{}) (int64, error)
	ReadJSONRecord(collection AdminCollection, id string, value interface{}) error
	RemoveJSONRecord(collection AdminCollection, id string) error
	ListJSONRecords(collection AdminCollection) ([]AdminRecordInfo, error)
}

// AdminRecordLocker optionally serializes read-check-write mutations for one
// record. FileAdminStore implements it with an atomic lock file; database-backed
// stores can map it to row locks, transactions, or compare-and-swap primitives.
type AdminRecordLocker interface {
	WithJSONRecordLock(collection AdminCollection, id string, fn func() error) error
}

// FileAdminStore persists management artifacts as JSON files under
// IKET_ADMIN_DATA_DIR-backed directories.
type FileAdminStore struct {
	BaseDir string
}

var _ AdminStore = FileAdminStore{}
var _ AdminRecordLocker = FileAdminStore{}

var defaultAdminStore AdminStore = FileAdminStore{}

func defaultManagementAdminStore() AdminStore {
	if defaultAdminStore != nil {
		return defaultAdminStore
	}
	return FileAdminStore{}
}

func (api *ManagementAPI) effectiveAdminStore() AdminStore {
	if api != nil {
		return adminStoreOrDefault(api.adminStore)
	}
	return defaultManagementAdminStore()
}

func adminStoreOrDefault(store AdminStore) AdminStore {
	if store != nil {
		return store
	}
	return defaultManagementAdminStore()
}

func isAdminRecordNotFound(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, errInvalidAdminRecordID)
}

func readAdminJSONRecordValue[T any](store AdminStore, collection AdminCollection, id string) (*T, error) {
	store = adminStoreOrDefault(store)
	var record T
	if err := store.ReadJSONRecord(collection, id, &record); err != nil {
		return nil, err
	}
	return &record, nil
}

func listAdminJSONRecordValues[T any](store AdminStore, collection AdminCollection) ([]T, error) {
	store = adminStoreOrDefault(store)
	entries, err := store.ListJSONRecords(collection)
	if err != nil {
		return nil, err
	}
	records := make([]T, 0, len(entries))
	for _, entry := range entries {
		record, err := readAdminJSONRecordValue[T](store, collection, entry.ID)
		if err != nil {
			continue
		}
		records = append(records, *record)
	}
	return records, nil
}

func writeAdminJSONRecord(collection AdminCollection, id string, value interface{}) (int64, error) {
	return defaultManagementAdminStore().WriteJSONRecord(collection, id, value)
}

func readAdminJSONRecord(collection AdminCollection, id string, value interface{}) error {
	return defaultManagementAdminStore().ReadJSONRecord(collection, id, value)
}

func removeAdminJSONRecord(collection AdminCollection, id string) error {
	return defaultManagementAdminStore().RemoveJSONRecord(collection, id)
}

func listAdminJSONRecords(collection AdminCollection) ([]AdminRecordInfo, error) {
	return defaultManagementAdminStore().ListJSONRecords(collection)
}

func (store FileAdminStore) JSONRecordPath(collection AdminCollection, id string) (string, error) {
	dir, err := store.collectionDir(collection)
	if err != nil {
		return "", err
	}
	id = strings.TrimSpace(id)
	if id == "" || id == "." || id == ".." || filepath.IsAbs(id) || strings.ContainsAny(id, `/\`) || filepath.Clean(id) != id {
		return "", errInvalidAdminRecordID
	}
	return filepath.Join(dir, id+".json"), nil
}

func (store FileAdminStore) WriteJSONRecord(collection AdminCollection, id string, value interface{}) (int64, error) {
	path, err := store.JSONRecordPath(collection, id)
	if err != nil {
		return 0, err
	}
	if err := ensureAdminDir(filepath.Dir(path), adminCollectionDirPerm(collection)); err != nil {
		return 0, err
	}
	return store.WriteJSONFile(path, value, adminCollectionRecordPerm(collection))
}

func (store FileAdminStore) ReadJSONRecord(collection AdminCollection, id string, value interface{}) error {
	path, err := store.JSONRecordPath(collection, id)
	if err != nil {
		return err
	}
	return store.ReadJSONFile(path, value)
}

func (store FileAdminStore) RemoveJSONRecord(collection AdminCollection, id string) error {
	path, err := store.JSONRecordPath(collection, id)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

func (store FileAdminStore) WithJSONRecordLock(collection AdminCollection, id string, fn func() error) error {
	if fn == nil {
		return nil
	}
	path, err := store.JSONRecordPath(collection, id)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := ensureAdminDir(dir, adminCollectionDirPerm(collection)); err != nil {
		return err
	}
	lockPath := path + ".lock"
	deadline := time.Now().Add(adminRecordLockAcquireTimeout)
	for {
		locked, err := acquireAdminRecordLockFile(lockPath)
		if err == nil && locked {
			fnErr := fn()
			unlockErr := releaseAdminRecordLockFile(lockPath)
			syncAdminDir(dir)
			if fnErr != nil {
				return fnErr
			}
			return unlockErr
		}
		if err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return errAdminRecordLockBusy
		}
		time.Sleep(adminRecordLockRetryInterval)
	}
}

func (store FileAdminStore) ListJSONRecords(collection AdminCollection) ([]AdminRecordInfo, error) {
	dir, err := store.collectionDir(collection)
	if err != nil {
		return nil, err
	}
	if err := ensureAdminDir(dir, adminCollectionDirPerm(collection)); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	records := make([]AdminRecordInfo, 0, len(entries))
	for _, entry := range entries {
		if entry.Type()&os.ModeType != 0 || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		records = append(records, AdminRecordInfo{
			ID:      strings.TrimSuffix(entry.Name(), ".json"),
			Name:    entry.Name(),
			Size:    info.Size(),
			ModTime: info.ModTime(),
		})
	}
	return records, nil
}

func acquireAdminRecordLockFile(lockPath string) (bool, error) {
	handle, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		_, _ = handle.WriteString(time.Now().UTC().Format(time.RFC3339Nano) + "\n")
		if closeErr := handle.Close(); closeErr != nil {
			_ = os.Remove(lockPath)
			return false, closeErr
		}
		return true, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return false, err
	}
	info, statErr := os.Lstat(lockPath)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		}
		return false, statErr
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, errUnsafeAdminRecordFile
	}
	if adminRecordLockStaleAfter > 0 && time.Since(info.ModTime()) > adminRecordLockStaleAfter {
		if removeErr := os.Remove(lockPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return false, removeErr
		}
	}
	return false, nil
}

func releaseAdminRecordLockFile(lockPath string) error {
	err := os.Remove(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (store FileAdminStore) collectionDir(collection AdminCollection) (string, error) {
	dirName, err := adminCollectionDirName(collection)
	if err != nil {
		return "", err
	}
	baseDir := strings.TrimSpace(store.BaseDir)
	if baseDir == "" {
		baseDir = adminDataDir()
	} else {
		baseDir = filepath.Clean(baseDir)
	}
	return filepath.Join(baseDir, dirName), nil
}

func adminCollectionDirName(collection AdminCollection) (string, error) {
	switch collection {
	case AdminCollectionCertificates:
		return "certificates", nil
	case AdminCollectionBackups:
		return "backups", nil
	case AdminCollectionEnrollmentTokens:
		return "enrollment-tokens", nil
	case AdminCollectionInstanceIdentity:
		return "instance-identity", nil
	case AdminCollectionRevisions:
		return "revisions", nil
	case AdminCollectionProposals:
		return "proposals", nil
	case AdminCollectionNotificationDeliveries:
		return "notification-deliveries", nil
	case AdminCollectionNotificationState:
		return "notification-state", nil
	case AdminCollectionPolicyIncidents:
		return "policy-incidents", nil
	case AdminCollectionPolicyIncidentHistory:
		return "policy-incident-history", nil
	case AdminCollectionPolicyIncidentHistoryCheckpoints:
		return "policy-incident-history-checkpoints", nil
	default:
		return "", errInvalidAdminCollection
	}
}

func adminCollectionDirPerm(collection AdminCollection) fs.FileMode {
	if collection == AdminCollectionEnrollmentTokens || collection == AdminCollectionInstanceIdentity || collection == AdminCollectionNotificationState || collection == AdminCollectionPolicyIncidents || collection == AdminCollectionPolicyIncidentHistory || collection == AdminCollectionPolicyIncidentHistoryCheckpoints {
		return 0700
	}
	return 0755
}

func adminCollectionRecordPerm(collection AdminCollection) fs.FileMode {
	if collection == AdminCollectionEnrollmentTokens || collection == AdminCollectionInstanceIdentity || collection == AdminCollectionNotificationState || collection == AdminCollectionPolicyIncidents || collection == AdminCollectionPolicyIncidentHistory || collection == AdminCollectionPolicyIncidentHistoryCheckpoints {
		return 0600
	}
	return 0644
}

func adminStorePersistenceConfigured(store AdminStore, collection AdminCollection) bool {
	store = adminStoreOrDefault(store)
	switch typed := store.(type) {
	case FileAdminStore:
		return fileAdminStorePersistenceConfigured(typed, collection)
	case *FileAdminStore:
		if typed == nil {
			return false
		}
		return fileAdminStorePersistenceConfigured(*typed, collection)
	default:
		return true
	}
}

func fileAdminStorePersistenceConfigured(store FileAdminStore, collection AdminCollection) bool {
	if strings.TrimSpace(store.BaseDir) != "" || strings.TrimSpace(os.Getenv(adminDataDirEnv)) != "" {
		return true
	}
	return fileAdminStoreCollectionExists(store, collection)
}

func fileAdminStoreCollectionExists(store FileAdminStore, collection AdminCollection) bool {
	dir, err := store.collectionDir(collection)
	if err != nil {
		return false
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return false
	}
	return info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func readAdminJSONFile(path string, value interface{}) error {
	return FileAdminStore{}.ReadJSONFile(path, value)
}

func writeAdminJSONFile(path string, value interface{}, perm fs.FileMode) (int64, error) {
	return FileAdminStore{}.WriteJSONFile(path, value, perm)
}

func (FileAdminStore) ReadJSONFile(path string, value interface{}) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errUnsafeAdminRecordFile
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func (FileAdminStore) WriteJSONFile(path string, value interface{}, perm fs.FileMode) (int64, error) {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return 0, err
	}
	if err := writeAdminFileAtomic(path, data, perm); err != nil {
		return 0, err
	}
	return int64(len(data)), nil
}

func writeAdminFileAtomic(path string, data []byte, perm fs.FileMode) (err error) {
	dir := filepath.Dir(path)
	if err := ensureAdminDir(dir, 0755); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpPath, path); err != nil {
		return err
	}
	syncAdminDir(dir)
	return nil
}

func ensureAdminDir(dir string, perm fs.FileMode) error {
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errUnsafeAdminCollectionDir
	}
	if perm == 0700 && info.Mode().Perm()&0077 != 0 {
		return os.Chmod(dir, 0700)
	}
	return nil
}

func syncAdminDir(dir string) {
	handle, err := os.Open(dir)
	if err != nil {
		return
	}
	defer handle.Close()
	_ = handle.Sync()
}
