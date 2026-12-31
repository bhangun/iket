package auditarchive

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func checkpointTestPath(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil { t.Fatal(err) }
	return filepath.Join(dir, name)
}

func checkpointTestSigner() HMACSigner {
	return HMACSigner{Key: []byte("0123456789abcdef0123456789abcdef")}
}

func TestCommitVerifiedSegmentPersistsAndAdvancesCheckpoint(t *testing.T) {
	ctx := context.Background()
	signer := checkpointTestSigner()
	store, err := NewFileCheckpointStore(checkpointTestPath(t, "archive-checkpoint.json"))
	if err != nil { t.Fatal(err) }
	segment := testArchiveSegment(t)
	now := time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC)
	checkpoint, err := CommitVerifiedSegment(ctx, store, signer, 0, segment, int64(len(segment.Events)), "", now)
	if err != nil { t.Fatal(err) }
	if checkpoint.Checkpoint.Generation != 1 { t.Fatalf("generation = %d", checkpoint.Checkpoint.Generation) }
	if checkpoint.Checkpoint.LastEventHash != segment.Manifest.Manifest.LastEventHash { t.Fatal("checkpoint did not record last event hash") }
	loaded, err := store.Load(ctx)
	if err != nil { t.Fatal(err) }
	if loaded.Checkpoint != checkpoint.Checkpoint || loaded.Signature != checkpoint.Signature { t.Fatal("loaded checkpoint differs from committed checkpoint") }
	info, err := os.Stat(filepath.Join(filepath.Dir(store.path), "archive-checkpoint.json"))
	if err != nil { t.Fatal(err) }
	if info.Mode().Perm() != 0600 { t.Fatalf("checkpoint permissions = %o", info.Mode().Perm()) }
}

func TestCommitVerifiedSegmentRequiresCrossSegmentContinuity(t *testing.T) {
	ctx := context.Background()
	signer := checkpointTestSigner()
	store, err := NewFileCheckpointStore(checkpointTestPath(t, "checkpoint.json"))
	if err != nil { t.Fatal(err) }
	first := testArchiveSegment(t)
	firstCheckpoint, err := CommitVerifiedSegment(ctx, store, signer, 0, first, 100, "", time.Now().UTC())
	if err != nil { t.Fatal(err) }

	created := time.Now().UTC().Add(time.Second)
	nextEvents := auditTestEvent(first.Manifest.Manifest.LastEventHash, created)
	second, err := Build(ctx, "segment-2", created, firstCheckpoint.Checkpoint.ManifestSHA256, nextEvents, signer)
	if err != nil { t.Fatal(err) }
	secondCheckpoint, err := CommitVerifiedSegment(ctx, store, signer, 1, second, 200, "", created)
	if err != nil { t.Fatal(err) }

	brokenEvents := auditTestEvent("wrong-anchor", created.Add(time.Second))
	broken, err := Build(ctx, "segment-3", created.Add(time.Second), secondCheckpoint.Checkpoint.ManifestSHA256, brokenEvents, signer)
	if err != nil { t.Fatal(err) }
	if _, err := CommitVerifiedSegment(ctx, store, signer, 2, broken, 300, "", created); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected chain continuity rejection, got %v", err)
	}
}

func TestCommitVerifiedSegmentRejectsRollbackAndStaleGeneration(t *testing.T) {
	ctx := context.Background()
	signer := checkpointTestSigner()
	store, err := NewFileCheckpointStore(checkpointTestPath(t, "checkpoint.json"))
	if err != nil { t.Fatal(err) }
	segment := testArchiveSegment(t)
	if _, err := CommitVerifiedSegment(ctx, store, signer, 0, segment, 100, "", time.Now()); err != nil { t.Fatal(err) }
	if _, err := CommitVerifiedSegment(ctx, store, signer, 0, segment, 200, "", time.Now()); !errors.Is(err, ErrCheckpointConflict) {
		t.Fatalf("expected stale generation conflict, got %v", err)
	}
	if _, err := CommitVerifiedSegment(ctx, store, signer, 1, segment, 99, "", time.Now()); !errors.Is(err, ErrCheckpointRollback) {
		t.Fatalf("expected source offset rollback rejection, got %v", err)
	}
}

func TestLoadRejectsTamperedCheckpointSignature(t *testing.T) {
	ctx := context.Background()
	signer := checkpointTestSigner()
	path := checkpointTestPath(t, "checkpoint.json")
	store, err := NewFileCheckpointStore(path)
	if err != nil { t.Fatal(err) }
	segment := testArchiveSegment(t)
	if _, err := CommitVerifiedSegment(ctx, store, signer, 0, segment, 100, "", time.Now()); err != nil { t.Fatal(err) }
	data, err := os.ReadFile(path)
	if err != nil { t.Fatal(err) }
	var signed SignedCheckpoint
	if err := json.Unmarshal(data, &signed); err != nil { t.Fatal(err) }
	signed.Checkpoint.SourceOffset++
	data, err = json.Marshal(signed)
	if err != nil { t.Fatal(err) }
	if err := os.WriteFile(path, data, 0600); err != nil { t.Fatal(err) }
	loaded, err := store.Load(ctx)
	if err != nil { t.Fatal(err) }
	if err := verifySignedCheckpoint(ctx, loaded, signer); err == nil { t.Fatal("expected tampered checkpoint signature rejection") }
}

func TestFileCheckpointStoreCompareAndSwapSerializesWriters(t *testing.T) {
	store, err := NewFileCheckpointStore(checkpointTestPath(t, "checkpoint.json"))
	if err != nil { t.Fatal(err) }
	ctx := context.Background()
	signer := checkpointTestSigner()
	first := testArchiveSegment(t)
	firstCheckpoint, err := CommitVerifiedSegment(ctx, store, signer, 0, first, 100, "", time.Now())
	if err != nil { t.Fatal(err) }
	created := time.Now().UTC().Add(time.Second)
	secondEvents := auditTestEvent(first.Manifest.Manifest.LastEventHash, created)
	second, err := Build(ctx, "segment-2", created, firstCheckpoint.Checkpoint.ManifestSHA256, secondEvents, signer)
	if err != nil { t.Fatal(err) }

	var wg sync.WaitGroup
	successes := 0
	var mu sync.Mutex
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := CommitVerifiedSegment(ctx, store, signer, 1, second, 200, "", created)
			if err == nil { mu.Lock(); successes++; mu.Unlock() }
		}()
	}
	wg.Wait()
	if successes != 1 { t.Fatalf("successful concurrent checkpoint commits = %d, want 1", successes) }
	loaded, err := store.Load(ctx)
	if err != nil { t.Fatal(err) }
	if loaded.Checkpoint.Generation != 2 { t.Fatalf("final generation = %d, want 2", loaded.Checkpoint.Generation) }
}

func TestFileCheckpointStoreRejectsNonRegularCheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoint.json")
	if err := os.Mkdir(path, 0700); err != nil { t.Fatal(err) }
	store, err := NewFileCheckpointStore(path)
	if err != nil { t.Fatal(err) }
	if _, err := store.Load(context.Background()); err == nil { t.Fatal("expected non-regular checkpoint path rejection") }
}
