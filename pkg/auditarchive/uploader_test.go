package auditarchive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
)

type memoryObjectStore struct {
	mu sync.Mutex
	objects map[string][]byte
	failReadback bool
}

func (m *memoryObjectStore) PutIfAbsent(_ context.Context, key string, body io.Reader, size int64, _ map[string]string) error {
	data, err := io.ReadAll(body)
	if err != nil { return err }
	if int64(len(data)) != size { return errors.New("size mismatch") }
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.objects == nil { m.objects = map[string][]byte{} }
	if _, ok := m.objects[key]; ok { return ErrObjectExists }
	m.objects[key] = data
	return nil
}

func (m *memoryObjectStore) Get(_ context.Context, key string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failReadback { return nil, errors.New("simulated readback failure") }
	data, ok := m.objects[key]
	if !ok { return nil, errors.New("not found") }
	return io.NopCloser(bytes.NewReader(append([]byte(nil), data...))), nil
}

func testArchiveSegment(t *testing.T) Segment {
	t.Helper()
	segment, _ := auditTestSegment(t)
	return segment
}

func TestArchiveSegmentPublishesManifestAfterVerifiedReadback(t *testing.T) {
	store := &memoryObjectStore{}
	signer := HMACSigner{Key: []byte("0123456789abcdef0123456789abcdef")}
	segment := testArchiveSegment(t)
	hash, err := ArchiveSegment(context.Background(), store, "segments/one.jsonl", segment, signer)
	if err != nil { t.Fatal(err) }
	if hash == "" { t.Fatal("expected manifest digest") }
	if _, ok := store.objects["segments/one.jsonl"]; !ok { t.Fatal("segment was not uploaded") }
	if _, ok := store.objects["segments/one.jsonl.manifest.json"]; !ok { t.Fatal("manifest commit marker was not published") }
}

func TestArchiveSegmentIsIdempotentForIdenticalObjects(t *testing.T) {
	store := &memoryObjectStore{}
	signer := HMACSigner{Key: []byte("0123456789abcdef0123456789abcdef")}
	segment := testArchiveSegment(t)
	if _, err := ArchiveSegment(context.Background(), store, "segments/one", segment, signer); err != nil { t.Fatal(err) }
	if _, err := ArchiveSegment(context.Background(), store, "segments/one", segment, signer); err != nil { t.Fatal(err) }
}

func TestArchiveSegmentRejectsConflictingExistingObject(t *testing.T) {
	store := &memoryObjectStore{objects: map[string][]byte{"segments/one": []byte("different")}}
	segment := testArchiveSegment(t)
	signer := HMACSigner{Key: []byte("0123456789abcdef0123456789abcdef")}
	if _, err := ArchiveSegment(context.Background(), store, "segments/one", segment, signer); !errors.Is(err, ErrObjectExists) { t.Fatalf("expected immutable conflict, got %v", err) }
}

func TestArchiveSegmentDoesNotPublishManifestWhenReadbackFails(t *testing.T) {
	store := &memoryObjectStore{failReadback: true}
	segment := testArchiveSegment(t)
	signer := HMACSigner{Key: []byte("0123456789abcdef0123456789abcdef")}
	if _, err := ArchiveSegment(context.Background(), store, "segments/one", segment, signer); err == nil { t.Fatal("expected read-back failure") }
	if _, ok := store.objects["segments/one.manifest.json"]; ok { t.Fatal("manifest must not be published before verified read-back") }
}
