package auditarchive

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testS3Store(t *testing.T, handler http.Handler) (*S3Store,*httptest.Server) {
	t.Helper()
	server:=httptest.NewServer(handler)
	store,err:=NewS3Store(S3Config{Endpoint:server.URL,Bucket:"iket-audit",Region:"us-east-1",AccessKey:"test-access",SecretKey:"0123456789abcdef0123456789abcdef",Prefix:"gateway/audit",HTTPClient:server.Client(),Now:func()time.Time{return time.Date(2026,12,5,1,2,3,0,time.UTC)}})
	if err!=nil{server.Close();t.Fatal(err)}
	return store,server
}
func TestS3StoreConditionalPutAndGet(t *testing.T){
	payload:="signed archive payload"
	store,server:=testS3Store(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.URL.Path!="/iket-audit/gateway/audit/segments/one.jsonl"{t.Errorf("unexpected path %s",r.URL.Path)}
		if r.Method==http.MethodPut{
			if r.Header.Get("If-None-Match")!="*"{t.Error("missing create-only condition")}
			if !strings.HasPrefix(r.Header.Get("Authorization"),"AWS4-HMAC-SHA256 "){t.Error("missing SigV4 authorization")}
			w.WriteHeader(http.StatusOK);return
		}
		if r.Method==http.MethodGet{_,_=io.WriteString(w,payload);return}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer server.Close()
	if err:=store.PutIfAbsent(context.Background(),"segments/one.jsonl",strings.NewReader(payload),int64(len(payload)),map[string]string{"sha256":"abc"});err!=nil{t.Fatal(err)}
	body,err:=store.Get(context.Background(),"segments/one.jsonl");if err!=nil{t.Fatal(err)};defer body.Close()
	got,err:=io.ReadAll(body);if err!=nil{t.Fatal(err)};if string(got)!=payload{t.Fatalf("got %q",got)}
}
func TestS3StoreMapsConditionalConflict(t *testing.T){
	store,server:=testS3Store(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(http.StatusPreconditionFailed)}));defer server.Close()
	err:=store.PutIfAbsent(context.Background(),"segments/one",strings.NewReader("x"),1,nil)
	if !errors.Is(err,ErrObjectExists){t.Fatalf("expected ErrObjectExists, got %v",err)}
}
func TestS3StoreRejectsInvalidKeysAndSizes(t *testing.T){
	store,server:=testS3Store(t,http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){t.Fatal("unexpected request")}));defer server.Close()
	for _,key:=range []string{"","../escape","a//b","/absolute","a/./b"}{if err:=store.PutIfAbsent(context.Background(),key,strings.NewReader(""),0,nil);err==nil{t.Errorf("expected key %q to be rejected",key)}}
	if err:=store.PutIfAbsent(context.Background(),"valid",strings.NewReader("too much"),2,nil);err==nil{t.Fatal("expected size mismatch")}
}
func TestNewS3StoreRequiresSecureConfiguration(t *testing.T){
	if _,err:=NewS3Store(S3Config{Endpoint:"file:///tmp",Bucket:"b",Region:"r",AccessKey:"a",SecretKey:"s"});err==nil{t.Fatal("expected invalid endpoint")}
	if _,err:=NewS3Store(S3Config{Endpoint:"https://s3.example",Bucket:"b",Region:"r",AccessKey:"a"});err==nil{t.Fatal("expected missing secret")}
}
