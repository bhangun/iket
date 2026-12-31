package auditarchive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ArchiveSegment uploads immutable event bytes, verifies a read-back copy,
// and only then publishes the signed manifest as the commit marker. Existing
// objects are accepted only when their exact bytes match the requested retry.
func ArchiveSegment(ctx context.Context, store ObjectStore, segmentKey string, segment Segment, signer ManifestSigner) (string, error) {
	if store == nil || segmentKey == "" { return "", errors.New("archive store and segment key are required") }
	if err := Verify(ctx, segment, signer); err != nil { return "", fmt.Errorf("verify local archive segment: %w",err) }
	if err := putImmutable(ctx,store,segmentKey,segment.Events,map[string]string{"sha256":segment.Manifest.Manifest.SegmentSHA256}); err != nil { return "", fmt.Errorf("store archive segment: %w",err) }
	stored,err:=store.Get(ctx,segmentKey);if err!=nil{return "",fmt.Errorf("read back archive segment: %w",err)}
	remote,readErr:=io.ReadAll(io.LimitReader(stored,MaxSegmentBytes+1));closeErr:=stored.Close()
	if readErr!=nil{return "",fmt.Errorf("read back archive segment: %w",readErr)}
	if closeErr!=nil{return "",fmt.Errorf("close archive segment response: %w",closeErr)}
	if !bytes.Equal(remote,segment.Events){return "",fmt.Errorf("%w: stored segment bytes differ from local segment",ErrInvalidArchive)}
	verified:=Segment{Manifest:segment.Manifest,Events:remote}
	if err:=Verify(ctx,verified,signer);err!=nil{return "",fmt.Errorf("verify read-back archive segment: %w",err)}
	manifestBytes,err:=json.Marshal(segment.Manifest);if err!=nil{return "",fmt.Errorf("encode signed archive manifest: %w",err)}
	manifestKey:=segmentKey+".manifest.json"
	if err:=putImmutable(ctx,store,manifestKey,manifestBytes,map[string]string{"segment-sha256":segment.Manifest.Manifest.SegmentSHA256});err!=nil{return "",fmt.Errorf("publish archive manifest: %w",err)}
	digest:=sha256.Sum256(manifestBytes)
	return hex.EncodeToString(digest[:]),nil
}

func putImmutable(ctx context.Context,store ObjectStore,key string,payload []byte,metadata map[string]string)error{
	err:=store.PutIfAbsent(ctx,key,bytes.NewReader(payload),int64(len(payload)),metadata)
	if err!=nil && !errors.Is(err,ErrObjectExists){return err}
	existing,getErr:=store.Get(ctx,key)
	if getErr!=nil{
		if errors.Is(err,ErrObjectExists){return fmt.Errorf("immutable object exists but cannot be read for idempotency verification: %w",getErr)}
		return fmt.Errorf("read back newly uploaded immutable object: %w",getErr)
	}
	actual,readErr:=io.ReadAll(io.LimitReader(existing,int64(len(payload))+1))
	closeErr:=existing.Close()
	if readErr!=nil{return readErr};if closeErr!=nil{return closeErr}
	if !bytes.Equal(actual,payload){return fmt.Errorf("%w: immutable object %q already contains different bytes",ErrObjectExists,key)}
	return nil
}
