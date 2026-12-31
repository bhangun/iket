package auditarchive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrNoCheckpoint = errors.New("archive checkpoint does not exist")
	ErrCheckpointConflict = errors.New("archive checkpoint generation conflict")
	ErrCheckpointRollback = errors.New("archive checkpoint would move backwards")
)

// Checkpoint is the durable commit position for the source audit log.
// SourceOffset is the byte offset immediately after the archived segment.
type Checkpoint struct {
	Version int `json:"version"`
	Generation uint64 `json:"generation"`
	SegmentID string `json:"segment_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	LastEventHash string `json:"last_event_hash"`
	SourceOffset int64 `json:"source_offset"`
	UpdatedAt time.Time `json:"updated_at"`
}

type SignedCheckpoint struct {
	Checkpoint Checkpoint `json:"checkpoint"`
	Signature string `json:"signature"`
}

// CheckpointStore must implement an atomic compare-and-swap. Implementations
// must not expose partially written checkpoint documents after a crash.
type CheckpointStore interface {
	Load(ctx context.Context) (SignedCheckpoint, error)
	CompareAndSwap(ctx context.Context, expectedGeneration uint64, next SignedCheckpoint) error
}

// CommitVerifiedSegment advances the checkpoint only after validating the
// complete segment and its continuity with the previously committed segment.
// initialEventHash is the trusted event-chain anchor before the first archive.
func CommitVerifiedSegment(ctx context.Context, store CheckpointStore, signer ManifestSigner, expectedGeneration uint64, segment Segment, sourceOffset int64, initialEventHash string, now time.Time) (SignedCheckpoint, error) {
	if store == nil || signer == nil {
		return SignedCheckpoint{}, errors.New("checkpoint store and signer are required")
	}
	if err := Verify(ctx, segment, signer); err != nil {
		return SignedCheckpoint{}, fmt.Errorf("verify archive segment before checkpoint: %w", err)
	}
	if sourceOffset <= 0 {
		return SignedCheckpoint{}, fmt.Errorf("%w: source offset must be positive", ErrCheckpointRollback)
	}
	if now.IsZero() {
		return SignedCheckpoint{}, fmt.Errorf("%w: checkpoint timestamp is required", ErrInvalidArchive)
	}
	if initialEventHash != "" {
		if len(initialEventHash) != 64 {
			return SignedCheckpoint{}, fmt.Errorf("%w: trusted initial event anchor must be a SHA-256 digest", ErrInvalidArchive)
		}
		if _, err := hex.DecodeString(initialEventHash); err != nil {
			return SignedCheckpoint{}, fmt.Errorf("%w: trusted initial event anchor is invalid", ErrInvalidArchive)
		}
	}
	current, err := store.Load(ctx)
	if errors.Is(err, ErrNoCheckpoint) {
		if expectedGeneration != 0 {
			return SignedCheckpoint{}, ErrCheckpointConflict
		}
		if segment.Manifest.Manifest.PreviousSegmentHash != "" || segment.Manifest.Manifest.FirstPreviousHash != initialEventHash {
			return SignedCheckpoint{}, fmt.Errorf("%w: first segment does not match trusted initial anchors", ErrInvalidArchive)
		}
	} else if err != nil {
		return SignedCheckpoint{}, fmt.Errorf("load archive checkpoint: %w", err)
	} else {
		if err := verifySignedCheckpoint(ctx, current, signer); err != nil {
			return SignedCheckpoint{}, fmt.Errorf("verify current archive checkpoint: %w", err)
		}
		prior := current.Checkpoint
		if prior.Generation != expectedGeneration {
			return SignedCheckpoint{}, ErrCheckpointConflict
		}
		if sourceOffset <= prior.SourceOffset {
			return SignedCheckpoint{}, ErrCheckpointRollback
		}
		m := segment.Manifest.Manifest
		if m.PreviousSegmentHash != prior.ManifestSHA256 || m.FirstPreviousHash != prior.LastEventHash {
			return SignedCheckpoint{}, fmt.Errorf("%w: segment does not continue the committed archive chain", ErrInvalidArchive)
		}
	}
	if expectedGeneration == ^uint64(0) {
		return SignedCheckpoint{}, errors.New("archive checkpoint generation exhausted")
	}
	manifestBytes, err := json.Marshal(segment.Manifest)
	if err != nil { return SignedCheckpoint{}, err }
	manifestDigest := sha256.Sum256(manifestBytes)
	checkpoint := Checkpoint{
		Version: 1,
		Generation: expectedGeneration + 1,
		SegmentID: segment.Manifest.Manifest.SegmentID,
		ManifestSHA256: hex.EncodeToString(manifestDigest[:]),
		LastEventHash: segment.Manifest.Manifest.LastEventHash,
		SourceOffset: sourceOffset,
		UpdatedAt: now.UTC(),
	}
	payload, err := json.Marshal(checkpoint)
	if err != nil { return SignedCheckpoint{}, err }
	signature, err := signer.Sign(ctx, payload)
	if err != nil { return SignedCheckpoint{}, fmt.Errorf("sign archive checkpoint: %w", err) }
	next := SignedCheckpoint{Checkpoint: checkpoint, Signature: hex.EncodeToString(signature)}
	if err := store.CompareAndSwap(ctx, expectedGeneration, next); err != nil {
		return SignedCheckpoint{}, err
	}
	return next, nil
}

func verifySignedCheckpoint(ctx context.Context, signed SignedCheckpoint, signer ManifestSigner) error {
	c := signed.Checkpoint
	if c.Version != 1 || c.Generation == 0 || strings.TrimSpace(c.SegmentID) == "" ||
		len(c.ManifestSHA256) != 64 || len(c.LastEventHash) != 64 || c.SourceOffset <= 0 || c.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: checkpoint metadata is invalid", ErrInvalidArchive)
	}
	if _, err := hex.DecodeString(c.ManifestSHA256); err != nil { return fmt.Errorf("%w: invalid checkpoint manifest digest", ErrInvalidArchive) }
	if _, err := hex.DecodeString(c.LastEventHash); err != nil { return fmt.Errorf("%w: invalid checkpoint event hash", ErrInvalidArchive) }
	payload, err := json.Marshal(c)
	if err != nil { return err }
	signature, err := hex.DecodeString(signed.Signature)
	if err != nil { return fmt.Errorf("%w: malformed checkpoint signature", ErrInvalidArchive) }
	if err := signer.Verify(ctx, payload, signature); err != nil { return fmt.Errorf("%w: checkpoint signature: %v", ErrInvalidArchive, err) }
	return nil
}
