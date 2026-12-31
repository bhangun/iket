package api

import (
 "os"
 "path/filepath"
 "testing"
 "time"
)

func TestFilterConfigActivationAudit(t *testing.T) {
 base:=time.Date(2026,12,5,1,0,0,0,time.UTC)
 events:=[]configActivationAuditEvent{{RevisionID:"rev-a",Action:"gateway_config_replace",Status:"active",OccurredAt:base},{RevisionID:"rev-b",Action:"restore_revision",Status:"failed",OccurredAt:base.Add(time.Minute)},{RevisionID:"rev-c",Action:"gateway_config_replace",Status:"pending",OccurredAt:base.Add(2*time.Minute)}}
 filtered,err:=filterConfigActivationAudit(events,map[string][]string{"action":{"gateway_config_replace"},"since":{base.Add(time.Minute).Format(time.RFC3339)}})
 if err!=nil {t.Fatal(err)}
 if len(filtered)!=1||filtered[0].RevisionID!="rev-c" {t.Fatalf("unexpected filtered events: %#v",filtered)}
}
func TestFilterConfigActivationAuditRejectsInvalidTimeRange(t *testing.T) {
 _,err:=filterConfigActivationAudit(nil,map[string][]string{"since":{"2026-12-05T02:00:00Z"},"until":{"2026-12-05T01:00:00Z"}})
 if err==nil {t.Fatal("expected reversed time range to be rejected")}
}
func TestParseConfigAuditPagination(t *testing.T) {
 limit,offset,err:=parseConfigAuditPagination(map[string][]string{"limit":{"25"},"offset":{"50"}})
 if err!=nil||limit!=25||offset!=50 {t.Fatalf("unexpected pagination: %d %d %v",limit,offset,err)}
 for _,query:=range []map[string][]string{{"limit":{"0"}},{"limit":{"1001"}},{"offset":{"-1"}},{"limit":{"invalid"}}} {if _,_,err:=parseConfigAuditPagination(query);err==nil {t.Fatalf("expected invalid pagination: %#v",query)}}
}
func TestReadConfigActivationAuditRejectsMalformedLine(t *testing.T) {
 dir:=t.TempDir(); previous,err:=os.Getwd(); if err!=nil {t.Fatal(err)}
 if err:=os.Chdir(dir);err!=nil {t.Fatal(err)}
 t.Cleanup(func(){_ = os.Chdir(previous)})
 path:=filepath.Join(adminDataDir(),"configuration-audit.jsonl")
 if err:=os.MkdirAll(filepath.Dir(path),0700);err!=nil {t.Fatal(err)}
 if err:=os.WriteFile(path,[]byte("{invalid}\n"),0600);err!=nil {t.Fatal(err)}
 if _,err:=readConfigActivationAudit();err==nil {t.Fatal("expected malformed audit event to fail closed")}
}
