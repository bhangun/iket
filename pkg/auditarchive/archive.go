package auditarchive

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const FormatVersion = 1
const MaxSegmentBytes = 64 << 20

var ErrObjectExists = errors.New("immutable archive object already exists")
var ErrInvalidArchive = errors.New("invalid audit archive")

type ObjectStore interface {
	PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64, metadata map[string]string) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
}

type ManifestSigner interface {
	Sign(ctx context.Context, payload []byte) ([]byte, error)
	Verify(ctx context.Context, payload, signature []byte) error
}

// Manifest binds the immutable event bytes, their complete internal hash chain,
// and the segment's position in the archive chain.
type Manifest struct {
	FormatVersion int       `json:"format_version"`
	SegmentID string `json:"segment_id"`
	CreatedAt time.Time `json:"created_at"`
	EventCount int `json:"event_count"`
	FirstPreviousHash string `json:"first_previous_hash"`
	FirstEventHash string `json:"first_event_hash"`
	LastEventHash string `json:"last_event_hash"`
	PreviousSegmentHash string `json:"previous_segment_hash,omitempty"`
	SegmentSHA256 string `json:"segment_sha256"`
	SegmentBytes int64 `json:"segment_bytes"`
}

type SignedManifest struct {
	Manifest Manifest `json:"manifest"`
	Signature string `json:"signature"`
}

type Segment struct { Manifest SignedManifest; Events []byte }

// configurationAuditEvent mirrors the JSON contract and field order used by
// pkg/api.auditEventHash. Keep this schema synchronized with that producer.
type configurationAuditEvent struct {
	RevisionID string `json:"revision_id"`
	Action string `json:"action"`
	Actor string `json:"actor"`
	Status string `json:"status"`
	BeforeHash string `json:"before_hash"`
	AfterHash string `json:"after_hash"`
	Label string `json:"label,omitempty"`
	ChangeRef string `json:"change_ref,omitempty"`
	Error string `json:"error,omitempty"`
	OccurredAt time.Time `json:"occurred_at"`
	PreviousEventHash string `json:"previous_event_hash,omitempty"`
	EventHash string `json:"event_hash,omitempty"`
}

func eventHash(event configurationAuditEvent) (string, error) {
	event.EventHash = ""
	payload, err := json.Marshal(event)
	if err != nil { return "", err }
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

func verifyEventChain(events []byte) (int, string, string, error) {
	if len(events) == 0 || len(events) > MaxSegmentBytes || events[len(events)-1] != '\n' {
		return 0, "", "", fmt.Errorf("%w: event bytes must be non-empty, bounded, and newline terminated", ErrInvalidArchive)
	}
	lines := bytes.Split(bytes.TrimSuffix(events, []byte("\n")), []byte("\n"))
	if len(lines) == 0 { return 0, "", "", fmt.Errorf("%w: empty event segment", ErrInvalidArchive) }
	previous := ""
	firstPrevious := ""
	for i, line := range lines {
		if len(line) == 0 { return 0, "", "", fmt.Errorf("%w: empty event at line %d", ErrInvalidArchive, i+1) }
		var event configurationAuditEvent
		if err := json.Unmarshal(line, &event); err != nil {
			return 0, "", "", fmt.Errorf("%w: decode event at line %d: %v", ErrInvalidArchive, i+1, err)
		}
		if event.EventHash == "" { return 0, "", "", fmt.Errorf("%w: event at line %d has no hash", ErrInvalidArchive, i+1) }
		canonical, err := json.Marshal(event)
		if err != nil { return 0, "", "", fmt.Errorf("%w: encode event at line %d: %v", ErrInvalidArchive, i+1, err) }
		if !bytes.Equal(canonical, line) { return 0, "", "", fmt.Errorf("%w: event at line %d is not canonical audit JSON", ErrInvalidArchive, i+1) }
		if i == 0 { firstPrevious = event.PreviousEventHash } else if event.PreviousEventHash != previous {
			return 0, "", "", fmt.Errorf("%w: previous event hash mismatch at line %d", ErrInvalidArchive, i+1)
		}
		calculated, err := eventHash(event)
		if err != nil { return 0, "", "", fmt.Errorf("%w: hash event at line %d: %v", ErrInvalidArchive, i+1, err) }
		if !hmac.Equal([]byte(calculated), []byte(event.EventHash)) {
			return 0, "", "", fmt.Errorf("%w: event hash mismatch at line %d", ErrInvalidArchive, i+1)
		}
		previous = event.EventHash
	}
	return len(lines), firstPrevious, previous, nil
}

func Build(ctx context.Context, id string, created time.Time, previousSegmentHash string, events []byte, signer ManifestSigner) (Segment, error) {
	if signer == nil || strings.TrimSpace(id) == "" {
		return Segment{}, fmt.Errorf("%w: signer and segment ID are required", ErrInvalidArchive)
	}
	count, firstPrevious, lastHash, err := verifyEventChain(events)
	if err != nil { return Segment{}, err }
	var first configurationAuditEvent
	if err := json.Unmarshal(bytes.SplitN(events, []byte("\n"), 2)[0], &first); err != nil { return Segment{}, fmt.Errorf("%w: first event: %v", ErrInvalidArchive, err) }
	digest := sha256.Sum256(events)
	m := Manifest{FormatVersion:FormatVersion, SegmentID:id, CreatedAt:created.UTC(), EventCount:count, FirstPreviousHash:firstPrevious, FirstEventHash:first.EventHash, LastEventHash:lastHash, PreviousSegmentHash:previousSegmentHash, SegmentSHA256:hex.EncodeToString(digest[:]), SegmentBytes:int64(len(events))}
	payload, err := json.Marshal(m)
	if err != nil { return Segment{}, err }
	sig, err := signer.Sign(ctx, payload)
	if err != nil { return Segment{}, fmt.Errorf("sign archive manifest: %w", err) }
	return Segment{Manifest:SignedManifest{Manifest:m, Signature:hex.EncodeToString(sig)}, Events:append([]byte(nil), events...)}, nil
}

// Verify checks the signature, byte digest, every event's own hash, every
// internal previous-event link, and the manifest's chain boundaries.
func Verify(ctx context.Context, s Segment, signer ManifestSigner) error {
	if signer == nil { return fmt.Errorf("%w: signer is required", ErrInvalidArchive) }
	m := s.Manifest.Manifest
	if m.FormatVersion != FormatVersion || strings.TrimSpace(m.SegmentID) == "" || m.EventCount < 1 || m.SegmentBytes != int64(len(s.Events)) {
		return fmt.Errorf("%w: manifest metadata mismatch", ErrInvalidArchive)
	}
	d := sha256.Sum256(s.Events)
	if hex.EncodeToString(d[:]) != m.SegmentSHA256 { return fmt.Errorf("%w: segment digest mismatch", ErrInvalidArchive) }
	count, firstPrevious, lastHash, err := verifyEventChain(s.Events)
	if err != nil { return err }
	var first configurationAuditEvent
	if err := json.Unmarshal(bytes.SplitN(s.Events, []byte("\n"), 2)[0], &first); err != nil { return fmt.Errorf("%w: first event: %v", ErrInvalidArchive, err) }
	if count != m.EventCount || firstPrevious != m.FirstPreviousHash || first.EventHash != m.FirstEventHash || lastHash != m.LastEventHash {
		return fmt.Errorf("%w: chain boundary mismatch", ErrInvalidArchive)
	}
	payload, err := json.Marshal(m)
	if err != nil { return err }
	sig, err := hex.DecodeString(s.Manifest.Signature)
	if err != nil { return fmt.Errorf("%w: malformed signature", ErrInvalidArchive) }
	if err := signer.Verify(ctx, payload, sig); err != nil { return fmt.Errorf("%w: manifest signature: %v", ErrInvalidArchive, err) }
	return nil
}

type HMACSigner struct { Key []byte }
func (s HMACSigner) Sign(_ context.Context, payload []byte) ([]byte, error) {
	if len(s.Key) < 32 { return nil, errors.New("archive HMAC key must be at least 32 bytes") }
	m := hmac.New(sha256.New, s.Key); _, _ = m.Write(payload); return m.Sum(nil), nil
}
func (s HMACSigner) Verify(ctx context.Context, payload, signature []byte) error {
	expected, err := s.Sign(ctx, payload); if err != nil { return err }
	if !hmac.Equal(expected, signature) { return errors.New("signature mismatch") }
	return nil
}
