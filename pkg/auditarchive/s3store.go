package auditarchive

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// S3Config configures a path-style S3-compatible endpoint. Endpoint may point
// to AWS S3, MinIO, or another implementation supporting SigV4 and conditional
// PutObject (If-None-Match: *).
type S3Config struct {
	Endpoint string
	Bucket string
	Region string
	AccessKey string
	SecretKey string
	SessionToken string
	Prefix string
	HTTPClient *http.Client
	Now func() time.Time
}

// S3Store implements ObjectStore using AWS Signature Version 4 and the
// S3 conditional-write API. TLS verification is provided by net/http defaults.
type S3Store struct {
	endpoint *url.URL
	bucket string
	region string
	accessKey string
	secretKey string
	sessionToken string
	prefix string
	client *http.Client
	now func() time.Time
}

func NewS3Store(cfg S3Config) (*S3Store, error) {
	endpoint, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || endpoint == nil || (endpoint.Scheme != "https" && endpoint.Scheme != "http") || endpoint.Host == "" || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("S3 archive endpoint must be an absolute http(s) URL without query or fragment")
	}
	if strings.TrimSpace(cfg.Bucket) == "" || strings.TrimSpace(cfg.Region) == "" || strings.TrimSpace(cfg.AccessKey) == "" || cfg.SecretKey == "" {
		return nil, errors.New("S3 archive bucket, region, access key, and secret key are required")
	}
	prefix := strings.Trim(cfg.Prefix, "/")
	if strings.Contains(prefix, "..") {
		return nil, errors.New("S3 archive prefix must not contain '..'")
	}
	client := cfg.HTTPClient
	if client == nil { client = http.DefaultClient }
	now := cfg.Now
	if now == nil { now = time.Now }
	return &S3Store{endpoint:endpoint,bucket:cfg.Bucket,region:cfg.Region,accessKey:cfg.AccessKey,secretKey:cfg.SecretKey,sessionToken:cfg.SessionToken,prefix:prefix,client:client,now:now},nil
}

func (s *S3Store) objectURL(key string) (*url.URL, error) {
	key = strings.TrimSpace(key)
	if key == "" || strings.HasPrefix(key, "/") || strings.Contains(key, "\\") {
		return nil, errors.New("S3 archive object key is invalid")
	}
	for _, part := range strings.Split(key, "/") {
		if part == "" || part == "." || part == ".." { return nil, errors.New("S3 archive object key contains an invalid path segment") }
	}
	fullKey := key
	if s.prefix != "" { fullKey = s.prefix + "/" + key }
	u := *s.endpoint
	base := strings.TrimRight(u.EscapedPath(), "/")
	segments := strings.Split(fullKey, "/")
	for i := range segments { segments[i] = url.PathEscape(segments[i]) }
	u.RawPath = base + "/" + url.PathEscape(s.bucket) + "/" + strings.Join(segments, "/")
	decoded, err := url.PathUnescape(u.RawPath)
	if err != nil { return nil, err }
	u.Path = decoded
	return &u, nil
}

func (s *S3Store) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64, metadata map[string]string) error {
	if size < 0 || size > MaxSegmentBytes+(1<<20) { return errors.New("S3 archive object size is outside the allowed range") }
	payload, err := io.ReadAll(io.LimitReader(body, size+1))
	if err != nil { return fmt.Errorf("read S3 archive object: %w",err) }
	if int64(len(payload)) != size { return fmt.Errorf("S3 archive object size mismatch: expected %d, got %d",size,len(payload)) }
	u, err := s.objectURL(key); if err != nil { return err }
	req, err := http.NewRequestWithContext(ctx,http.MethodPut,u.String(),bytes.NewReader(payload)); if err != nil { return err }
	req.Header.Set("If-None-Match","*")
	req.Header.Set("Content-Length",strconv.Itoa(len(payload)))
	for name,value := range metadata {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || strings.ContainsAny(name," \t\r\n:") || strings.ContainsAny(value,"\r\n") { return errors.New("invalid S3 archive metadata") }
		req.Header.Set("x-amz-meta-"+name,value)
	}
	s.sign(req,payload)
	resp,err:=s.client.Do(req);if err!=nil{return fmt.Errorf("put S3 archive object: %w",err)}
	defer resp.Body.Close()
	if resp.StatusCode==http.StatusPreconditionFailed || resp.StatusCode==http.StatusConflict { return ErrObjectExists }
	if resp.StatusCode<200 || resp.StatusCode>=300 { return s.responseError("put",resp) }
	_,_ = io.Copy(io.Discard,resp.Body)
	return nil
}

func (s *S3Store) Get(ctx context.Context,key string)(io.ReadCloser,error){
	u,err:=s.objectURL(key);if err!=nil{return nil,err}
	req,err:=http.NewRequestWithContext(ctx,http.MethodGet,u.String(),nil);if err!=nil{return nil,err}
	s.sign(req,nil)
	resp,err:=s.client.Do(req);if err!=nil{return nil,fmt.Errorf("get S3 archive object: %w",err)}
	if resp.StatusCode<200 || resp.StatusCode>=300 { defer resp.Body.Close();return nil,s.responseError("get",resp) }
	return resp.Body,nil
}

func (s *S3Store) responseError(operation string,resp *http.Response)error{
	body,_:=io.ReadAll(io.LimitReader(resp.Body,4096))
	return fmt.Errorf("S3 archive %s failed: HTTP %d: %s",operation,resp.StatusCode,strings.TrimSpace(string(body)))
}

func (s *S3Store) sign(req *http.Request,payload []byte){
	now:=s.now().UTC()
	amzDate:=now.Format("20060102T150405Z")
	date:=now.Format("20060102")
	sum:=sha256.Sum256(payload)
	payloadHash:=hex.EncodeToString(sum[:])
	req.Header.Set("x-amz-content-sha256",payloadHash)
	req.Header.Set("x-amz-date",amzDate)
	if s.sessionToken!="" { req.Header.Set("x-amz-security-token",s.sessionToken) }
	names:=[]string{"host"}
	values:=map[string]string{"host":req.URL.Host}
	for name,all:=range req.Header {
		lower:=strings.ToLower(name)
		if strings.HasPrefix(lower,"x-amz-") { names=append(names,lower);values[lower]=strings.Join(all,",") }
	}
	if req.Header.Get("If-None-Match")!="" { names=append(names,"if-none-match");values["if-none-match"]=req.Header.Get("If-None-Match") }
	sort.Strings(names)
	canonicalHeaders:=strings.Builder{}
	unique:=names[:0]
	for _,name:=range names { if len(unique)==0 || unique[len(unique)-1]!=name { unique=append(unique,name) } }
	for _,name:=range unique { canonicalHeaders.WriteString(name);canonicalHeaders.WriteByte(':');canonicalHeaders.WriteString(strings.TrimSpace(values[name]));canonicalHeaders.WriteByte('\n') }
	signedHeaders:=strings.Join(unique,";")
	canonicalURI:=req.URL.EscapedPath()
	if canonicalURI=="" { canonicalURI="/" }
	canonicalRequest:=req.Method+"\n"+canonicalURI+"\n"+req.URL.Query().Encode()+"\n"+canonicalHeaders.String()+"\n"+signedHeaders+"\n"+payloadHash
	canonicalSum:=sha256.Sum256([]byte(canonicalRequest))
	scope:=date+"/"+s.region+"/s3/aws4_request"
	stringToSign:="AWS4-HMAC-SHA256\n"+amzDate+"\n"+scope+"\n"+hex.EncodeToString(canonicalSum[:])
	dateKey:=hmacSHA256([]byte("AWS4"+s.secretKey),date)
	regionKey:=hmacSHA256(dateKey,s.region)
	serviceKey:=hmacSHA256(regionKey,"s3")
	signingKey:=hmacSHA256(serviceKey,"aws4_request")
	signature:=hex.EncodeToString(hmacSHA256(signingKey,stringToSign))
	req.Header.Set("Authorization","AWS4-HMAC-SHA256 Credential="+s.accessKey+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func hmacSHA256(key []byte,value string)[]byte{mac:=hmac.New(sha256.New,key);_,_=mac.Write([]byte(value));return mac.Sum(nil)}
