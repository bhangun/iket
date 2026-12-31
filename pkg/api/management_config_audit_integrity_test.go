package api

import (
 "encoding/json"
	"fmt"
	"sync"
 "os"
 "path/filepath"
 "testing"
 "time"
)

func withAuditTestDirectory(t *testing.T) {
 t.Helper()
 dir:=t.TempDir()
 previous,err:=os.Getwd();if err!=nil{t.Fatal(err)}
 if err:=os.Chdir(dir);err!=nil{t.Fatal(err)}
 t.Cleanup(func(){_ = os.Chdir(previous)})
}

func TestConfigurationAuditHashChain(t *testing.T) {
 withAuditTestDirectory(t)
 event:=configActivationAuditEvent{RevisionID:"rev-one",Action:"gateway_config_replace",Actor:"management-api",Status:"pending",OccurredAt:time.Date(2026,12,5,1,0,0,0,time.UTC)}
 if err:=appendConfigActivationAudit(event);err!=nil{t.Fatal(err)}
 event.Status="active";event.OccurredAt=event.OccurredAt.Add(time.Second)
 if err:=appendConfigActivationAudit(event);err!=nil{t.Fatal(err)}
 result,err:=verifyConfigurationAuditChain();if err!=nil{t.Fatal(err)}
 if result["valid"]!=true||result["checked_events"]!=2{t.Fatalf("unexpected verification result: %#v",result)}
}

func TestConfigurationAuditDetectsTampering(t *testing.T) {
 withAuditTestDirectory(t)
 event:=configActivationAuditEvent{RevisionID:"rev-one",Action:"gateway_config_replace",Actor:"operator",Status:"pending",OccurredAt:time.Now().UTC()}
 if err:=appendConfigActivationAudit(event);err!=nil{t.Fatal(err)}
 events,err:=readConfigActivationAuditRaw();if err!=nil{t.Fatal(err)}
 events[0].Actor="attacker"
 payload,err:=json.Marshal(events[0]);if err!=nil{t.Fatal(err)}
 path:=configActivationAuditPath()
 if err:=os.WriteFile(path,append(payload,'\n'),0600);err!=nil{t.Fatal(err)}
 result,err:=verifyConfigurationAuditChain();if err!=nil{t.Fatal(err)}
 if result["valid"]!=false||result["invalid_event"]!=1||result["reason"]!="event_hash_mismatch"{t.Fatalf("expected tampering to be detected: %#v",result)}
}

func TestConfigurationAuditAcceptsLegacyRecordsAsUnverifiedAnchors(t *testing.T) {
 withAuditTestDirectory(t)
 dir:=filepath.Dir(configActivationAuditPath());if err:=os.MkdirAll(dir,0700);err!=nil{t.Fatal(err)}
 legacy:=configActivationAuditEvent{RevisionID:"rev-legacy",Action:"gateway_config_replace",Actor:"management-api",Status:"active",OccurredAt:time.Now().UTC()}
 payload,err:=json.Marshal(legacy);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(configActivationAuditPath(),append(payload,'\n'),0600);err!=nil{t.Fatal(err)}
 result,err:=verifyConfigurationAuditChain();if err!=nil{t.Fatal(err)}
 if result["valid"]!=true||result["legacy_events"]!=1{t.Fatalf("expected legacy event to be reported: %#v",result)}
 if err:=appendConfigActivationAudit(configActivationAuditEvent{RevisionID:"rev-new",Action:"gateway_config_replace",Status:"pending"});err!=nil{t.Fatal(err)}
 result,err=verifyConfigurationAuditChain();if err!=nil{t.Fatal(err)}
 if result["valid"]!=true||result["checked_events"]!=2{t.Fatalf("expected chained event after legacy anchor: %#v",result)}
}


func TestConfigurationAuditConcurrentAppendsPreserveChain(t *testing.T) {
	withAuditTestDirectory(t)
	const writers = 24
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- appendConfigActivationAudit(configActivationAuditEvent{
				RevisionID: fmt.Sprintf("rev-%d", i),
				Action: "concurrent_test",
				Actor: "test",
				Status: "active",
				OccurredAt: time.Now().UTC(),
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil { t.Fatal(err) }
	}
	result, err := verifyConfigurationAuditChain()
	if err != nil { t.Fatal(err) }
	if result["valid"] != true || result["checked_events"] != writers {
		t.Fatalf("concurrent appends produced invalid chain: %#v", result)
	}
}

func TestConfigurationAuditRejectsTruncatedTailAndDoesNotAppend(t *testing.T) {
	withAuditTestDirectory(t)
	if err := appendConfigActivationAudit(configActivationAuditEvent{
		RevisionID: "rev-good", Action: "test", Status: "active",
	}); err != nil { t.Fatal(err) }
	file, err := os.OpenFile(configActivationAuditPath(), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil { t.Fatal(err) }
	if _, err := file.WriteString("{\"revision_id\":"); err != nil { t.Fatal(err) }
	if err := file.Close(); err != nil { t.Fatal(err) }

	if _, err := readConfigActivationAuditRaw(); err == nil {
		t.Fatal("expected truncated final record to be rejected")
	}
	if err := appendConfigActivationAudit(configActivationAuditEvent{
		RevisionID: "rev-after-torn", Action: "test", Status: "active",
	}); err == nil {
		t.Fatal("append must fail closed when existing audit history is truncated")
	}
}

func TestConfigurationAuditRefusesAppendAfterTampering(t *testing.T) {
	withAuditTestDirectory(t)
	if err := appendConfigActivationAudit(configActivationAuditEvent{
		RevisionID: "rev-one", Action: "test", Actor: "alice", Status: "active",
	}); err != nil { t.Fatal(err) }
	events, err := readConfigActivationAuditRaw()
	if err != nil { t.Fatal(err) }
	events[0].Actor = "tampered"
	payload, err := json.Marshal(events[0])
	if err != nil { t.Fatal(err) }
	if err := os.WriteFile(configActivationAuditPath(), append(payload, '\n'), 0600); err != nil { t.Fatal(err) }

	if err := appendConfigActivationAudit(configActivationAuditEvent{
		RevisionID: "rev-two", Action: "test", Status: "active",
	}); err == nil {
		t.Fatal("append must fail closed when the previous event hash is invalid")
	}
}


func TestConfigurationAuditRejectsLegacyRecordAfterChainStarts(t *testing.T) {
	withAuditTestDirectory(t)
	if err := appendConfigActivationAudit(configActivationAuditEvent{
		RevisionID: "rev-chained", Action: "test", Status: "active",
	}); err != nil { t.Fatal(err) }
	events, err := readConfigActivationAuditRaw()
	if err != nil { t.Fatal(err) }
	legacy := configActivationAuditEvent{
		RevisionID: "rev-injected-legacy", Action: "test", Status: "active",
		OccurredAt: time.Now().UTC(),
	}
	payload, err := json.Marshal(legacy)
	if err != nil { t.Fatal(err) }
	file, err := os.OpenFile(configActivationAuditPath(), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil { t.Fatal(err) }
	if _, err := file.Write(append(payload, '\n')); err != nil { t.Fatal(err) }
	if err := file.Close(); err != nil { t.Fatal(err) }

	result, err := verifyConfigurationAuditChain()
	if err != nil { t.Fatal(err) }
	if result["valid"] != false || result["reason"] != "legacy_event_after_chain_start" {
		t.Fatalf("expected inserted legacy event to be rejected: %#v (initial chain events: %d)", result, len(events))
	}
}


func TestConfigurationAuditRejectsValidJSONWithoutRecordTerminator(t *testing.T) {
	withAuditTestDirectory(t)
	payload, err := json.Marshal(configActivationAuditEvent{
		RevisionID: "rev-uncommitted", Action: "test", Status: "active",
	})
	if err != nil { t.Fatal(err) }
	if err := os.MkdirAll(filepath.Dir(configActivationAuditPath()), 0700); err != nil { t.Fatal(err) }
	if err := os.WriteFile(configActivationAuditPath(), payload, 0600); err != nil { t.Fatal(err) }
	if _, err := readConfigActivationAuditRaw(); err == nil {
		t.Fatal("expected record without newline terminator to be rejected")
	}
}
