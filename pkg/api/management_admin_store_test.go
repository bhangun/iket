package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

func TestWriteAdminJSONFileWritesAtomicallyWithMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "record.json")

	size, err := writeAdminJSONFile(path, map[string]string{"version": "one"}, 0600)
	if err != nil {
		t.Fatalf("failed to write admin JSON file: %v", err)
	}
	if size == 0 {
		t.Fatalf("expected non-empty JSON payload size")
	}

	size, err = writeAdminJSONFile(path, map[string]string{"version": "two"}, 0640)
	if err != nil {
		t.Fatalf("failed to replace admin JSON file: %v", err)
	}
	if size == 0 {
		t.Fatalf("expected non-empty replacement JSON payload size")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read admin JSON file: %v", err)
	}
	var payload map[string]string
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("failed to decode admin JSON file: %v", err)
	}
	if payload["version"] != "two" {
		t.Fatalf("expected replacement payload, got %v", payload)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("failed to stat admin JSON file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0640 {
		t.Fatalf("expected replacement mode 0640, got %v", got)
	}

	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatalf("failed to list admin JSON dir: %v", err)
	}
	for _, entry := range entries {
		if entry.Name() != filepath.Base(path) {
			t.Fatalf("unexpected leftover temp file %q", entry.Name())
		}
	}
}

func TestFileAdminStoreImplementsJSONRecordLifecycle(t *testing.T) {
	dir := t.TempDir()
	fileStore := FileAdminStore{BaseDir: dir}
	var store AdminStore = fileStore

	size, err := store.WriteJSONRecord(AdminCollectionProposals, "record", map[string]string{"version": "one"})
	if err != nil {
		t.Fatalf("failed to write through admin store: %v", err)
	}
	if size == 0 {
		t.Fatalf("expected non-empty admin store payload")
	}

	var payload map[string]string
	if err := store.ReadJSONRecord(AdminCollectionProposals, "record", &payload); err != nil {
		t.Fatalf("failed to read through admin store: %v", err)
	}
	if payload["version"] != "one" {
		t.Fatalf("unexpected admin store payload: %v", payload)
	}

	path, err := fileStore.JSONRecordPath(AdminCollectionProposals, "record")
	if err != nil {
		t.Fatalf("failed to resolve admin store path: %v", err)
	}
	records, err := store.ListJSONRecords(AdminCollectionProposals)
	if err != nil {
		t.Fatalf("failed to list through admin store: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("expected one admin store record, got %d", len(records))
	}
	if records[0].ID != "record" || records[0].Name != "record.json" || records[0].Size == 0 {
		t.Fatalf("unexpected admin store record metadata: %+v", records[0])
	}

	if err := store.RemoveJSONRecord(AdminCollectionProposals, "record"); err != nil {
		t.Fatalf("failed to remove through admin store: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected admin store record to be removed, got %v", err)
	}
}

func TestFileAdminStoreJSONRecordLockSerializesWriters(t *testing.T) {
	store := FileAdminStore{BaseDir: t.TempDir()}
	entered := make(chan struct{})
	done := make(chan error, 1)

	err := store.WithJSONRecordLock(AdminCollectionPolicyIncidentHistoryCheckpoints, "checkpoint", func() error {
		go func() {
			done <- store.WithJSONRecordLock(AdminCollectionPolicyIncidentHistoryCheckpoints, "checkpoint", func() error {
				close(entered)
				return nil
			})
		}()
		select {
		case <-entered:
			return errors.New("second writer entered before first lock was released")
		case <-time.After(50 * time.Millisecond):
			return nil
		}
	})
	if err != nil {
		t.Fatalf("first lock failed: %v", err)
	}

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatalf("expected second writer to enter after first lock released")
	}
	if err := <-done; err != nil {
		t.Fatalf("second lock failed: %v", err)
	}

	path, err := store.JSONRecordPath(AdminCollectionPolicyIncidentHistoryCheckpoints, "checkpoint")
	if err != nil {
		t.Fatalf("failed to resolve record path: %v", err)
	}
	if _, err := os.Stat(path + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected lock file to be removed, got %v", err)
	}
}

func TestFileAdminStoreUsesCollectionDirectoryPermissions(t *testing.T) {
	dir := t.TempDir()
	store := FileAdminStore{BaseDir: dir}

	if _, err := store.WriteJSONRecord(AdminCollectionEnrollmentTokens, "token", map[string]string{"token": "redacted"}); err != nil {
		t.Fatalf("failed to write sensitive admin record: %v", err)
	}

	collectionDir := filepath.Join(dir, "enrollment-tokens")
	info, err := os.Stat(collectionDir)
	if err != nil {
		t.Fatalf("failed to stat sensitive collection dir: %v", err)
	}
	if got := info.Mode().Perm(); got != 0700 {
		t.Fatalf("expected sensitive collection dir mode 0700, got %v", got)
	}

	recordPath := filepath.Join(collectionDir, "token.json")
	recordInfo, err := os.Stat(recordPath)
	if err != nil {
		t.Fatalf("failed to stat sensitive record: %v", err)
	}
	if got := recordInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("expected sensitive record mode 0600, got %v", got)
	}

	if _, err := store.WriteJSONRecord(AdminCollectionNotificationState, "state", map[string]string{"checksum": "abc"}); err != nil {
		t.Fatalf("failed to write notification state admin record: %v", err)
	}
	stateDir := filepath.Join(dir, "notification-state")
	stateDirInfo, err := os.Stat(stateDir)
	if err != nil {
		t.Fatalf("failed to stat notification state dir: %v", err)
	}
	if got := stateDirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("expected notification state dir mode 0700, got %v", got)
	}
	stateRecordInfo, err := os.Stat(filepath.Join(stateDir, "state.json"))
	if err != nil {
		t.Fatalf("failed to stat notification state record: %v", err)
	}
	if got := stateRecordInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("expected notification state record mode 0600, got %v", got)
	}

	if _, err := store.WriteJSONRecord(AdminCollectionPolicyIncidents, "incident", map[string]string{"incident_id": "pal-1"}); err != nil {
		t.Fatalf("failed to write policy incident admin record: %v", err)
	}
	incidentDir := filepath.Join(dir, "policy-incidents")
	incidentDirInfo, err := os.Stat(incidentDir)
	if err != nil {
		t.Fatalf("failed to stat policy incident dir: %v", err)
	}
	if got := incidentDirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("expected policy incident dir mode 0700, got %v", got)
	}
	incidentRecordInfo, err := os.Stat(filepath.Join(incidentDir, "incident.json"))
	if err != nil {
		t.Fatalf("failed to stat policy incident record: %v", err)
	}
	if got := incidentRecordInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("expected policy incident record mode 0600, got %v", got)
	}

	if _, err := store.WriteJSONRecord(AdminCollectionPolicyIncidentHistory, "history", map[string]string{"incident_id": "pal-1"}); err != nil {
		t.Fatalf("failed to write policy incident history admin record: %v", err)
	}
	historyDir := filepath.Join(dir, "policy-incident-history")
	historyDirInfo, err := os.Stat(historyDir)
	if err != nil {
		t.Fatalf("failed to stat policy incident history dir: %v", err)
	}
	if got := historyDirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("expected policy incident history dir mode 0700, got %v", got)
	}
	historyRecordInfo, err := os.Stat(filepath.Join(historyDir, "history.json"))
	if err != nil {
		t.Fatalf("failed to stat policy incident history record: %v", err)
	}
	if got := historyRecordInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("expected policy incident history record mode 0600, got %v", got)
	}

	if _, err := store.WriteJSONRecord(AdminCollectionPolicyIncidentHistoryCheckpoints, "checkpoint", map[string]string{"consumer": "agent"}); err != nil {
		t.Fatalf("failed to write policy incident history checkpoint admin record: %v", err)
	}
	checkpointDir := filepath.Join(dir, "policy-incident-history-checkpoints")
	checkpointDirInfo, err := os.Stat(checkpointDir)
	if err != nil {
		t.Fatalf("failed to stat policy incident history checkpoint dir: %v", err)
	}
	if got := checkpointDirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("expected policy incident history checkpoint dir mode 0700, got %v", got)
	}
	checkpointRecordInfo, err := os.Stat(filepath.Join(checkpointDir, "checkpoint.json"))
	if err != nil {
		t.Fatalf("failed to stat policy incident history checkpoint record: %v", err)
	}
	if got := checkpointRecordInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("expected policy incident history checkpoint record mode 0600, got %v", got)
	}
}

func TestAdminJSONRecordPathRejectsUnsafeIDs(t *testing.T) {
	dir := t.TempDir()
	unsafeIDs := []string{
		"",
		" ",
		".",
		"..",
		"../escape",
		"nested/id",
		`nested\id`,
		filepath.Join(dir, "absolute"),
	}

	store := FileAdminStore{BaseDir: dir}
	for _, id := range unsafeIDs {
		if path, err := store.JSONRecordPath(AdminCollectionProposals, id); !errors.Is(err, errInvalidAdminRecordID) {
			t.Fatalf("expected unsafe id %q to be rejected, got path=%q err=%v", id, path, err)
		}
	}

	path, err := store.JSONRecordPath(AdminCollectionProposals, "record-1.2.3")
	if err != nil {
		t.Fatalf("expected safe id to pass validation: %v", err)
	}
	if path != filepath.Join(dir, "proposals", "record-1.2.3.json") {
		t.Fatalf("unexpected safe record path %q", path)
	}
}

func TestReadAdminJSONRecordRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	collectionDir := filepath.Join(dir, "proposals")
	if err := os.MkdirAll(collectionDir, 0755); err != nil {
		t.Fatalf("failed to create collection dir: %v", err)
	}
	target := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(target, []byte(`{"version":"outside"}`), 0644); err != nil {
		t.Fatalf("failed to write symlink target: %v", err)
	}
	link := filepath.Join(collectionDir, "record.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("skipping symlink safety test: %v", err)
	}

	var payload map[string]string
	err := (FileAdminStore{BaseDir: dir}).ReadJSONRecord(AdminCollectionProposals, "record", &payload)
	if !errors.Is(err, errUnsafeAdminRecordFile) {
		t.Fatalf("expected symlinked admin record to be rejected, got payload=%v err=%v", payload, err)
	}
}

func TestFileAdminStoreRejectsSymlinkedCollectionDir(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(target, 0755); err != nil {
		t.Fatalf("failed to create symlink target dir: %v", err)
	}
	link := filepath.Join(dir, "proposals")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("skipping symlinked collection dir safety test: %v", err)
	}

	_, err := (FileAdminStore{BaseDir: dir}).WriteJSONRecord(AdminCollectionProposals, "record", map[string]string{"version": "outside"})
	if !errors.Is(err, errUnsafeAdminCollectionDir) {
		t.Fatalf("expected symlinked admin collection dir to be rejected, got %v", err)
	}
}

func TestListAdminJSONRecordValuesSkipsUnreadableRecords(t *testing.T) {
	dir := t.TempDir()
	store := FileAdminStore{BaseDir: dir}

	if _, err := store.WriteJSONRecord(AdminCollectionProposals, "good", map[string]string{"id": "good"}); err != nil {
		t.Fatalf("failed to write readable admin record: %v", err)
	}
	collectionDir := filepath.Join(dir, "proposals")
	if err := os.WriteFile(filepath.Join(collectionDir, "broken.json"), []byte(`{"id":`), 0644); err != nil {
		t.Fatalf("failed to write corrupt admin record: %v", err)
	}

	records, err := listAdminJSONRecordValues[map[string]string](store, AdminCollectionProposals)
	if err != nil {
		t.Fatalf("failed to list typed admin records: %v", err)
	}
	if len(records) != 1 || records[0]["id"] != "good" {
		t.Fatalf("expected only readable admin record, got %v", records)
	}
}

func TestWithAdminStoreRoutesNotificationDeliveriesThroughInjectedStore(t *testing.T) {
	dir := t.TempDir()
	api := &ManagementAPI{}
	WithAdminStore(FileAdminStore{BaseDir: dir})(api)

	err := api.saveNotificationDeliveryRecord(notificationDeliveryRecord{
		ID:      "delivery",
		Event:   "proposal.approved",
		Success: true,
	})
	if err != nil {
		t.Fatalf("failed to save notification delivery through injected store: %v", err)
	}

	recordPath := filepath.Join(dir, "notification-deliveries", "delivery.json")
	if _, err := os.Stat(recordPath); err != nil {
		t.Fatalf("expected notification delivery in injected store: %v", err)
	}

	records, err := api.listNotificationDeliveryRecords()
	if err != nil {
		t.Fatalf("failed to list notification deliveries through injected store: %v", err)
	}
	if len(records) != 1 || records[0]["id"] != "delivery" {
		t.Fatalf("unexpected injected-store notification deliveries: %v", records)
	}

	loaded, err := api.loadNotificationDeliveryRecord("delivery")
	if err != nil {
		t.Fatalf("failed to load notification delivery through injected store: %v", err)
	}
	if loaded.Event != "proposal.approved" || !loaded.Success {
		t.Fatalf("unexpected injected-store notification delivery: %+v", loaded)
	}
}

func TestWithAdminStoreRoutesBackupsAndRevisionsThroughInjectedStore(t *testing.T) {
	dir := t.TempDir()
	api := &ManagementAPI{}
	WithAdminStore(FileAdminStore{BaseDir: dir})(api)
	cfg := &config.Config{Server: config.ServerConfig{Port: 8088}}

	backupID, filename, size, err := api.createConfigBackup(cfg)
	if err != nil {
		t.Fatalf("failed to create backup through injected store: %v", err)
	}
	if backupID == "" || filename != backupID+".json" || size == 0 {
		t.Fatalf("unexpected backup metadata id=%q filename=%q size=%d", backupID, filename, size)
	}
	if _, err := os.Stat(filepath.Join(dir, "backups", filename)); err != nil {
		t.Fatalf("expected backup in injected store: %v", err)
	}
	backups, err := api.listConfigBackups()
	if err != nil {
		t.Fatalf("failed to list backups through injected store: %v", err)
	}
	if len(backups) != 1 || backups[0]["id"] != backupID {
		t.Fatalf("unexpected injected-store backups: %v", backups)
	}

	revisionID, err := api.saveConfigRevision("unit_test", "label", "note", "CHG-1", map[string]interface{}{"kind": "test"}, cfg)
	if err != nil {
		t.Fatalf("failed to save revision through injected store: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "revisions", revisionID+".json")); err != nil {
		t.Fatalf("expected revision in injected store: %v", err)
	}
	loaded, err := api.loadConfigRevision(revisionID)
	if err != nil {
		t.Fatalf("failed to load revision through injected store: %v", err)
	}
	if loaded.Action != "unit_test" || loaded.Label != "label" || loaded.Config == nil || loaded.Config.Server.Port != 8088 {
		t.Fatalf("unexpected injected-store revision: %+v", loaded)
	}
	revisions, err := api.listConfigRevisions()
	if err != nil {
		t.Fatalf("failed to list revisions through injected store: %v", err)
	}
	if len(revisions) != 1 || revisions[0]["id"] != revisionID {
		t.Fatalf("unexpected injected-store revisions: %v", revisions)
	}
}

func TestWithAdminStoreRoutesCertificatesAndEnrollmentTokensThroughInjectedStore(t *testing.T) {
	dir := t.TempDir()
	api := &ManagementAPI{}
	WithAdminStore(FileAdminStore{BaseDir: dir})(api)

	meta, err := api.saveManagedCertificate("gateway", "server", testAdminStoreCertificatePEM(t), "")
	if err != nil {
		t.Fatalf("failed to save certificate through injected store: %v", err)
	}
	certificateID, _ := meta["id"].(string)
	if certificateID == "" {
		t.Fatalf("expected saved certificate id in metadata: %v", meta)
	}
	if _, err := os.Stat(filepath.Join(dir, "certificates", certificateID+".json")); err != nil {
		t.Fatalf("expected certificate in injected store: %v", err)
	}
	certificates, err := api.loadManagedCertificates()
	if err != nil {
		t.Fatalf("failed to load certificates through injected store: %v", err)
	}
	if len(certificates) != 1 || certificates[0]["id"] != certificateID {
		t.Fatalf("unexpected injected-store certificates: %v", certificates)
	}
	if err := api.deleteManagedCertificate(certificateID); err != nil {
		t.Fatalf("failed to delete certificate through injected store: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "certificates", certificateID+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected injected-store certificate to be removed, got %v", err)
	}

	now := time.Now().UTC()
	token := enrollmentTokenRecord{
		ID:        "token",
		Name:      "ops",
		TokenHash: "redacted",
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
		ClientCN:  "iket-ops",
	}
	if err := api.saveEnrollmentTokenRecord(token); err != nil {
		t.Fatalf("failed to save enrollment token through injected store: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "enrollment-tokens", "token.json")); err != nil {
		t.Fatalf("expected enrollment token in injected store: %v", err)
	}
	tokens, err := api.listEnrollmentTokenRecords()
	if err != nil {
		t.Fatalf("failed to list enrollment tokens through injected store: %v", err)
	}
	if len(tokens) != 1 || tokens[0].ID != "token" {
		t.Fatalf("unexpected injected-store enrollment tokens: %v", tokens)
	}
	loaded, err := api.loadEnrollmentTokenRecord("token")
	if err != nil {
		t.Fatalf("failed to load enrollment token through injected store: %v", err)
	}
	if loaded.Name != "ops" || loaded.ClientCN != "iket-ops" {
		t.Fatalf("unexpected injected-store enrollment token: %+v", loaded)
	}
	if err := api.deleteEnrollmentTokenRecord("token"); err != nil {
		t.Fatalf("failed to delete enrollment token through injected store: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "enrollment-tokens", "token.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected injected-store enrollment token to be removed, got %v", err)
	}
}

func TestWithAdminStoreRoutesProposalsThroughInjectedStore(t *testing.T) {
	dir := t.TempDir()
	api := &ManagementAPI{}
	WithAdminStore(FileAdminStore{BaseDir: dir})(api)
	cfg := &config.Config{Server: config.ServerConfig{Port: 8099}}

	proposalID, err := api.saveConfigProposalDraft(configProposalDraft{
		Action:            "config_merge",
		Strategy:          "merge",
		Proposer:          "deploy-bot",
		Environment:       "staging",
		Label:             "rollout",
		Note:              "proposal note",
		ChangeRef:         "CHG-9",
		RequiredApprovals: 1,
		Summary:           map[string]interface{}{"action": "merge"},
		Config:            cfg,
	})
	if err != nil {
		t.Fatalf("failed to save proposal through injected store: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "proposals", proposalID+".json")); err != nil {
		t.Fatalf("expected proposal in injected store: %v", err)
	}

	proposals, err := api.listConfigProposals()
	if err != nil {
		t.Fatalf("failed to list proposals through injected store: %v", err)
	}
	if len(proposals) != 1 || proposals[0]["id"] != proposalID {
		t.Fatalf("unexpected injected-store proposals: %v", proposals)
	}

	loaded, err := api.loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load proposal through injected store: %v", err)
	}
	if loaded.Action != "config_merge" || loaded.Config == nil || loaded.Config.Server.Port != 8099 {
		t.Fatalf("unexpected injected-store proposal: %+v", loaded)
	}

	loaded.Status = "approved"
	if err := api.saveConfigProposalRecord(loaded); err != nil {
		t.Fatalf("failed to update proposal through injected store: %v", err)
	}
	updated, err := api.loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to reload updated proposal through injected store: %v", err)
	}
	if updated.Status != "approved" {
		t.Fatalf("expected updated proposal status, got %q", updated.Status)
	}
}

func TestSaveConfigProposalDraftNormalizesAndCopiesMutableFields(t *testing.T) {
	dir := t.TempDir()
	api := &ManagementAPI{}
	WithAdminStore(FileAdminStore{BaseDir: dir})(api)

	canaryServices := []string{"identity"}
	canarySteps := []int{10, 50}
	cfg := &config.Config{Server: config.ServerConfig{Port: 8099}}
	proposalID, err := api.saveConfigProposalDraft(configProposalDraft{
		Action:              "config_merge",
		Strategy:            " merge ",
		Proposer:            " deploy-bot ",
		Environment:         " staging ",
		SourceConfigHash:    " source-hash ",
		CanaryServices:      canaryServices,
		CanarySteps:         canarySteps,
		CanaryMaxP95Latency: " 500ms ",
		CanaryAutoInterval:  " 1m ",
		CanaryAutoReviewer:  " ops-bot ",
		Label:               " rollout ",
		Note:                " proposal note ",
		ChangeRef:           " CHG-9 ",
		Config:              cfg,
	})
	if err != nil {
		t.Fatalf("failed to save proposal draft: %v", err)
	}

	canaryServices[0] = "mutated"
	canarySteps[0] = 99
	cfg.Server.Port = 9000

	loaded, err := api.loadConfigProposal(proposalID)
	if err != nil {
		t.Fatalf("failed to load proposal draft: %v", err)
	}
	if loaded.Strategy != "merge" || loaded.CreatedBy != "deploy-bot" || loaded.Environment != "staging" {
		t.Fatalf("expected trimmed proposal metadata, got strategy=%q created_by=%q environment=%q", loaded.Strategy, loaded.CreatedBy, loaded.Environment)
	}
	if loaded.SourceConfigHash != "source-hash" || loaded.CanaryMaxP95Latency != "500ms" || loaded.CanaryAutoInterval != "1m" || loaded.CanaryAutoReviewer != "ops-bot" {
		t.Fatalf("expected trimmed proposal canary metadata, got %+v", loaded)
	}
	if len(loaded.CanaryServices) != 1 || loaded.CanaryServices[0] != "identity" {
		t.Fatalf("expected proposal canary services to be copied, got %v", loaded.CanaryServices)
	}
	if len(loaded.CanarySteps) != 2 || loaded.CanarySteps[0] != 10 {
		t.Fatalf("expected proposal canary steps to be copied, got %v", loaded.CanarySteps)
	}
	if loaded.Config == nil || loaded.Config.Server.Port != 8099 {
		t.Fatalf("expected proposal config to be cloned, got %+v", loaded.Config)
	}
}

func TestAdminStoreLoadersTreatUnsafeIDsAsNotFound(t *testing.T) {
	unsafeID := "../escape"

	if _, err := loadConfigProposal(unsafeID); !coreerrors.IsCode(err, coreerrors.CodeProposalNotFound) {
		t.Fatalf("expected unsafe proposal id to look not found, got %v", err)
	}
	if _, err := loadConfigRevision(unsafeID); !coreerrors.IsCode(err, coreerrors.CodeRevisionNotFound) {
		t.Fatalf("expected unsafe revision id to look not found, got %v", err)
	}
	if err := restoreConfigBackup(nil, unsafeID); !coreerrors.IsCode(err, coreerrors.CodeBackupNotFound) {
		t.Fatalf("expected unsafe backup id to look not found, got %v", err)
	}
	if err := deleteManagedCertificate(unsafeID); !coreerrors.IsCode(err, coreerrors.CodeCertificateNotFound) {
		t.Fatalf("expected unsafe certificate id to look not found, got %v", err)
	}
	if _, err := loadEnrollmentTokenRecord(unsafeID); !coreerrors.IsCode(err, coreerrors.CodeEnrollmentTokenNotFound) {
		t.Fatalf("expected unsafe enrollment token id to look not found, got %v", err)
	}
	if err := deleteEnrollmentTokenRecord(unsafeID); !coreerrors.IsCode(err, coreerrors.CodeEnrollmentTokenNotFound) {
		t.Fatalf("expected unsafe enrollment token delete to look not found, got %v", err)
	}
	if _, err := loadNotificationDeliveryRecord(unsafeID); !coreerrors.IsCode(err, coreerrors.CodeNotificationDeliveryNotFound) {
		t.Fatalf("expected unsafe notification delivery id to look not found, got %v", err)
	}
}

func TestEnrollmentTokenRecordIDsTreatOversizedSafeIDAsNotFound(t *testing.T) {
	oversizedID := strings.Repeat("a", maxEnrollmentTokenComponentLength+1)

	if _, err := loadEnrollmentTokenRecord(oversizedID); !coreerrors.IsCode(err, coreerrors.CodeEnrollmentTokenNotFound) {
		t.Fatalf("expected oversized enrollment token id to look not found, got %v", err)
	}
	if err := deleteEnrollmentTokenRecord(oversizedID); !coreerrors.IsCode(err, coreerrors.CodeEnrollmentTokenNotFound) {
		t.Fatalf("expected oversized enrollment token delete to look not found, got %v", err)
	}
}

func testAdminStoreCertificatePEM(t *testing.T) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate test certificate key: %v", err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "iket-admin-store-test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to generate test certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
