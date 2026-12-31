package auditarchive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func auditTestEvent(previous string, occurred time.Time) []byte {
	event := configurationAuditEvent{
		RevisionID: "revision-1", Action: "activate", Actor: "operator",
		Status: "active", BeforeHash: "before", AfterHash: "after",
		OccurredAt: occurred.UTC(), PreviousEventHash: previous,
	}
	hash, err := eventHash(event)
	if err != nil { panic(err) }
	event.EventHash = hash
	encoded, err := json.Marshal(event)
	if err != nil { panic(err) }
	return append(encoded, '\n')
}

func auditTestSegment(t *testing.T) (Segment, HMACSigner) {
	t.Helper()
	signer := HMACSigner{Key: []byte("0123456789abcdef0123456789abcdef")}
	now := time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC)
	first := auditTestEvent("", now)
	var event configurationAuditEvent
	if err := json.Unmarshal(first, &event); err != nil { t.Fatal(err) }
	second := auditTestEvent(event.EventHash, now.Add(time.Second))
	segment, err := Build(context.Background(), "segment-1", now, "", append(first, second...), signer)
	if err != nil { t.Fatal(err) }
	return segment, signer
}

func TestBuildAndVerifySegment(t *testing.T) {
	segment, signer := auditTestSegment(t)
	if err := Verify(context.Background(), segment, signer); err != nil { t.Fatal(err) }
}

func TestVerifyRejectsTampering(t *testing.T) {
	segment, signer := auditTestSegment(t)
	segment.Events[0] = '['
	if err := Verify(context.Background(), segment, signer); err == nil { t.Fatal("expected tamper rejection") }
}

func TestBuildRejectsBrokenInternalChain(t *testing.T) {
	now := time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC)
	first := auditTestEvent("", now)
	events := append(first, auditTestEvent("not-the-first-hash", now.Add(time.Second))...)
	signer := HMACSigner{Key: []byte("0123456789abcdef0123456789abcdef")}
	if _, err := Build(context.Background(), "segment-1", now, "", events, signer); err == nil {
		t.Fatal("expected internal chain mismatch rejection")
	}
}

func TestVerifyRejectsEventHashMismatchWithValidManifestSignature(t *testing.T) {
	segment, signer := auditTestSegment(t)
	// Change a valid JSON field but leave the event hash unchanged, then
	// recompute and re-sign the outer manifest to isolate event verification.
	segment.Events = bytes.Replace(segment.Events, []byte("operator"), []byte("operatorX"), 1)
	digest := sha256.Sum256(segment.Events)
	segment.Manifest.Manifest.SegmentSHA256 = hex.EncodeToString(digest[:])
	segment.Manifest.Manifest.SegmentBytes = int64(len(segment.Events))
	payload, err := json.Marshal(segment.Manifest.Manifest)
	if err != nil { t.Fatal(err) }
	signature, err := signer.Sign(context.Background(), payload)
	if err != nil { t.Fatal(err) }
	segment.Manifest.Signature = hex.EncodeToString(signature)
	if err := Verify(context.Background(), segment, signer); err == nil {
		t.Fatal("expected event integrity rejection")
	}
}

func TestBuildRejectsNonCanonicalAndMalformedRecords(t *testing.T) {
	signer := HMACSigner{Key: []byte("0123456789abcdef0123456789abcdef")}
	if _, err := Build(context.Background(), "segment-1", time.Now(), "", []byte("{\"event_hash\":\"h1\"}"), signer); err == nil {
		t.Fatal("expected missing newline rejection")
	}
	if _, err := Build(context.Background(), "segment-1", time.Now(), "", []byte("{\"event_hash\":\"\"}\n"), signer); err == nil {
		t.Fatal("expected missing hash rejection")
	}
	valid := auditTestEvent("", time.Now().UTC())
	nonCanonical := append([]byte(" "), valid...)
	if _, err := Build(context.Background(), "segment-1", time.Now(), "", nonCanonical, signer); err == nil {
		t.Fatal("expected non-canonical JSON rejection")
	}
}
