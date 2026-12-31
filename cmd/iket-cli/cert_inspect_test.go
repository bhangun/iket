package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestCertificate(t *testing.T, path string, cert *x509.Certificate) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:cert.Raw})
	if err:=os.WriteFile(path,data,0600); err!=nil { t.Fatal(err) }
}

func makeTestCAAndClient(t *testing.T, now time.Time, clientExpiry time.Time) (string,string,string) {
	t.Helper()
	caKey,err:=rsa.GenerateKey(rand.Reader,2048); if err!=nil {t.Fatal(err)}
	caTemplate:=&x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"test CA"},NotBefore:now.Add(-time.Hour),NotAfter:now.AddDate(1,0,0),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageCRLSign}
	caDER,err:=x509.CreateCertificate(rand.Reader,caTemplate,caTemplate,&caKey.PublicKey,caKey); if err!=nil {t.Fatal(err)}
	ca,err:=x509.ParseCertificate(caDER); if err!=nil {t.Fatal(err)}
	clientKey,err:=rsa.GenerateKey(rand.Reader,2048); if err!=nil {t.Fatal(err)}
	clientTemplate:=&x509.Certificate{SerialNumber:big.NewInt(2),Subject:pkix.Name{CommonName:"test client"},NotBefore:now.Add(-time.Hour),NotAfter:clientExpiry,KeyUsage:x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	clientDER,err:=x509.CreateCertificate(rand.Reader,clientTemplate,ca,&clientKey.PublicKey,caKey); if err!=nil {t.Fatal(err)}
	dir:=t.TempDir()
	caPath,certPath,keyPath:=filepath.Join(dir,"ca.crt"),filepath.Join(dir,"client.crt"),filepath.Join(dir,"client.key")
	writeTestCertificate(t,caPath,ca)
	writeTestCertificate(t,certPath,&x509.Certificate{Raw:clientDER})
	keyPEM:=pem.EncodeToMemory(&pem.Block{Type:"RSA PRIVATE KEY",Bytes:x509.MarshalPKCS1PrivateKey(clientKey)})
	if err:=os.WriteFile(keyPath,keyPEM,0600); err!=nil {t.Fatal(err)}
	return caPath,certPath,keyPath
}

func TestInspectContextCertificatesHealthy(t *testing.T) {
	now:=time.Now()
	ca,cert,key:=makeTestCAAndClient(t,now,now.AddDate(0,3,0))
	items,err:=inspectContextCertificates(Context{CAFile:ca,CertFile:cert,KeyFile:key},now)
	if err!=nil {t.Fatal(err)}
	if len(items)!=2 || items[0].Status!="healthy" || items[1].Status!="healthy" {t.Fatalf("unexpected health: %#v",items)}
}

func TestInspectContextCertificatesWarnsBeforeExpiry(t *testing.T) {
	now:=time.Now()
	ca,cert,key:=makeTestCAAndClient(t,now,now.Add(10*24*time.Hour))
	items,err:=inspectContextCertificates(Context{CAFile:ca,CertFile:cert,KeyFile:key},now)
	if err!=nil {t.Fatal(err)}
	if items[1].Status!="expiring" {t.Fatalf("expected expiring, got %q",items[1].Status)}
}

func TestInspectContextCertificatesDetectsExpiredClient(t *testing.T) {
	now:=time.Now()
	ca,cert,key:=makeTestCAAndClient(t,now,now.Add(-time.Hour))
	items,err:=inspectContextCertificates(Context{CAFile:ca,CertFile:cert,KeyFile:key},now)
	if err!=nil {t.Fatal(err)}
	if items[1].Status!="expired" {t.Fatalf("expected expired, got %q",items[1].Status)}
	if !certificateHealthHasCriticalIssue(items) {t.Fatal("expected expired certificate to be critical")}
}

func TestInspectContextCertificatesRejectsMismatchedKey(t *testing.T) {
	now:=time.Now()
	ca,cert,key:=makeTestCAAndClient(t,now,now.AddDate(0,3,0))
	otherKey,err:=rsa.GenerateKey(rand.Reader,2048); if err!=nil {t.Fatal(err)}
	otherPEM:=pem.EncodeToMemory(&pem.Block{Type:"RSA PRIVATE KEY",Bytes:x509.MarshalPKCS1PrivateKey(otherKey)})
	if err:=os.WriteFile(key,otherPEM,0600); err!=nil {t.Fatal(err)}
	if _,err:=inspectContextCertificates(Context{CAFile:ca,CertFile:cert,KeyFile:key},now); err==nil {t.Fatal("expected mismatched key error")}
}

func TestInspectContextCertificatesRequiresCompleteContext(t *testing.T) {
	if _,err:=inspectContextCertificates(Context{CertFile:"client.crt"},time.Now()); err==nil {t.Fatal("expected incomplete context error")}
}
