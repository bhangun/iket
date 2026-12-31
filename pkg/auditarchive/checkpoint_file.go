package auditarchive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"path/filepath"
	"sync"
)

// FileCheckpointStore persists a signed checkpoint with same-directory atomic
// replacement, file fsync, and directory fsync. The lock serializes processes.
type FileCheckpointStore struct {
	path string
	mu sync.Mutex
}

func NewFileCheckpointStore(path string) (*FileCheckpointStore, error) {
	path = filepath.Clean(path)
	if path == "." || strings.TrimSpace(path) == "" {
		return nil, errors.New("checkpoint path is required")
	}
	return &FileCheckpointStore{path:path}, nil
}

func (s *FileCheckpointStore) Load(ctx context.Context) (SignedCheckpoint, error) {
	if err := ctx.Err(); err != nil { return SignedCheckpoint{}, err }
	s.mu.Lock()
	defer s.mu.Unlock()
	var result SignedCheckpoint
	err := withArchiveCheckpointLock(s.path, func() error {
		if err := ctx.Err(); err != nil { return err }
		data, err := readCheckpointFile(s.path)
		if errors.Is(err, os.ErrNotExist) { return ErrNoCheckpoint }
		if err != nil { return fmt.Errorf("read archive checkpoint: %w", err) }
		if err := json.Unmarshal(data, &result); err != nil { return fmt.Errorf("%w: decode checkpoint: %v", ErrInvalidArchive, err) }
		return nil
	})
	return result, err
}

func (s *FileCheckpointStore) CompareAndSwap(ctx context.Context, expectedGeneration uint64, next SignedCheckpoint) error {
	if err := ctx.Err(); err != nil { return err }
	data, err := json.Marshal(next)
	if err != nil { return err }
	if len(data) > 64*1024 { return errors.New("archive checkpoint exceeds size limit") }
	s.mu.Lock()
	defer s.mu.Unlock()
	return withArchiveCheckpointLock(s.path, func() error {
		if err := ctx.Err(); err != nil { return err }
		currentGeneration := uint64(0)
		currentBytes, readErr := readCheckpointFile(s.path)
		if readErr == nil {
			var current SignedCheckpoint
			if err := json.Unmarshal(currentBytes, &current); err != nil { return fmt.Errorf("%w: decode existing checkpoint: %v", ErrInvalidArchive, err) }
			currentGeneration = current.Checkpoint.Generation
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return fmt.Errorf("read current archive checkpoint: %w", readErr)
		}
		if currentGeneration != expectedGeneration { return ErrCheckpointConflict }
		if next.Checkpoint.Generation != expectedGeneration+1 { return ErrCheckpointConflict }
		dir := filepath.Dir(s.path)
		if err := os.MkdirAll(dir, 0700); err != nil { return fmt.Errorf("create checkpoint directory: %w", err) }
		if info, err := os.Lstat(s.path); err == nil && !info.Mode().IsRegular() {
			return errors.New("archive checkpoint path must be a regular file")
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		temp, err := os.CreateTemp(dir, ".archive-checkpoint-*")
		if err != nil { return fmt.Errorf("create checkpoint temporary file: %w", err) }
		tempName := temp.Name()
		defer os.Remove(tempName)
		if err := temp.Chmod(0600); err != nil { temp.Close(); return err }
		if _, err := temp.Write(data); err != nil { temp.Close(); return fmt.Errorf("write checkpoint: %w", err) }
		if err := temp.Sync(); err != nil { temp.Close(); return fmt.Errorf("sync checkpoint: %w", err) }
		if err := temp.Close(); err != nil { return fmt.Errorf("close checkpoint: %w", err) }
		if err := os.Rename(tempName, s.path); err != nil { return fmt.Errorf("publish checkpoint: %w", err) }
		directory, err := os.Open(dir)
		if err != nil { return fmt.Errorf("open checkpoint directory for sync: %w", err) }
		defer directory.Close()
		if err := directory.Sync(); err != nil { return fmt.Errorf("sync checkpoint directory: %w", err) }
		return nil
	})
}

func readCheckpointFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil { return nil, err }
	if !info.Mode().IsRegular() {
		return nil, errors.New("archive checkpoint path must be a regular file")
	}
	if info.Size() <= 0 || info.Size() > 64*1024 {
		return nil, fmt.Errorf("%w: checkpoint file size is invalid", ErrInvalidArchive)
	}
	return os.ReadFile(path)
}
