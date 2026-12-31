package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppendConfigActivationAuditIsDurableAndRestricted(t *testing.T) {
	workingDir := t.TempDir()
	previous, err := os.Getwd()
	if err != nil { t.Fatal(err) }
	if err := os.Chdir(workingDir); err != nil { t.Fatal(err) }
	t.Cleanup(func() { _ = os.Chdir(previous) })

	event := configActivationAuditEvent{
		RevisionID: "rev-20261202-100000.000000001",
		Action: "gateway_config_replace",
		Actor: "management-api",
		Status: "pending",
		BeforeHash: "sha256-before",
		AfterHash: "sha256-after",
		Label: "release-42",
		ChangeRef: "CHG-42",
		OccurredAt: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
	}
	if err := appendConfigActivationAudit(event); err != nil { t.Fatal(err) }
	event.Status = "active"
	event.OccurredAt = event.OccurredAt.Add(time.Second)
	if err := appendConfigActivationAudit(event); err != nil { t.Fatal(err) }

	path := configActivationAuditPath()
	info, err := os.Stat(path)
	if err != nil { t.Fatal(err) }
	if got := info.Mode().Perm(); got != 0600 { t.Fatalf("audit file mode = %o, want 600", got) }
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil { t.Fatal(err) }
	if got := dirInfo.Mode().Perm(); got != 0700 { t.Fatalf("audit directory mode = %o, want 700", got) }

	data, err := os.ReadFile(path)
	if err != nil { t.Fatal(err) }
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 { t.Fatalf("expected two lifecycle events, got %d", len(lines)) }
	var first, second configActivationAuditEvent
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil { t.Fatal(err) }
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil { t.Fatal(err) }
	if first.Status != "pending" || second.Status != "active" {
		t.Fatalf("unexpected lifecycle sequence: %q then %q", first.Status, second.Status)
	}
	if strings.Contains(string(data), "password") || strings.Contains(string(data), "secret-value") {
		t.Fatalf("audit log unexpectedly contains configuration secret material")
	}
}

func TestAppendConfigActivationAuditRejectsUnknownState(t *testing.T) {
	err := appendConfigActivationAudit(configActivationAuditEvent{
		RevisionID: "rev-test",
		Action: "test",
		Status: "completed",
	})
	if err == nil { t.Fatal("expected unsupported lifecycle state to be rejected") }
}
