package api

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var configAuditMu sync.Mutex

const maxConfigAuditRecordBytes = 1024 * 1024

type configActivationAuditEvent struct {
	RevisionID        string    `json:"revision_id"`
	Action            string    `json:"action"`
	Actor             string    `json:"actor"`
	Status            string    `json:"status"`
	BeforeHash        string    `json:"before_hash"`
	AfterHash         string    `json:"after_hash"`
	Label             string    `json:"label,omitempty"`
	ChangeRef         string    `json:"change_ref,omitempty"`
	Error             string    `json:"error,omitempty"`
	OccurredAt        time.Time `json:"occurred_at"`
	PreviousEventHash string    `json:"previous_event_hash,omitempty"`
	EventHash         string    `json:"event_hash,omitempty"`
}

func configActivationAuditPath() string {
	return filepath.Join(adminDataDir(), "configuration-audit.jsonl")
}

func auditEventHash(event configActivationAuditEvent) (string, error) {
	event.EventHash = ""
	payload, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// readConfigActivationAuditRaw returns events in append order. A malformed or
// truncated final record is an error: silently appending after a torn record
// would make the hash chain ambiguous and hide an incomplete audit history.
func readConfigActivationAuditRaw() ([]configActivationAuditEvent, error) {
	var events []configActivationAuditEvent
	err := withConfigAuditFileLock(func() error {
		var readErr error
		events, readErr = readConfigActivationAuditRawUnlocked()
		return readErr
	})
	return events, err
}

func readConfigActivationAuditRawUnlocked() ([]configActivationAuditEvent, error) {
	file, err := os.Open(configActivationAuditPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []configActivationAuditEvent{}, nil
		}
		return nil, fmt.Errorf("open configuration audit log: %w", err)
	}
	defer file.Close()

	events := make([]configActivationAuditEvent, 0)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), maxConfigAuditRecordBytes)
	for line := 1; scanner.Scan(); line++ {
		var event configActivationAuditEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			return nil, fmt.Errorf("decode configuration audit event on line %d: %w", line, err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read configuration audit log (record exceeds %d bytes or I/O failed): %w", maxConfigAuditRecordBytes, err)
	}
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat configuration audit log: %w", err)
	}
	if info.Size() > 0 {
		var last [1]byte
		if _, err := file.ReadAt(last[:], info.Size()-1); err != nil {
			return nil, fmt.Errorf("inspect configuration audit log tail: %w", err)
		}
		if last[0] != '\n' {
			return nil, fmt.Errorf("configuration audit log ends with an incomplete record (missing newline)")
		}
	}
	return events, nil
}

func appendConfigActivationAudit(event configActivationAuditEvent) error {
	switch event.Status {
	case "pending", "active", "failed", "rolled_back":
	default:
		return fmt.Errorf("unsupported configuration audit status %q", event.Status)
	}
	if strings.TrimSpace(event.RevisionID) == "" || strings.TrimSpace(event.Action) == "" {
		return fmt.Errorf("configuration audit event requires revision_id and action")
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}

	dir := adminDataDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create admin data directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("restrict admin data directory permissions: %w", err)
	}

	// Keep the in-process mutex for platforms without advisory file locks and
	// to avoid needless lock-file contention between goroutines.
	configAuditMu.Lock()
	defer configAuditMu.Unlock()

	return withConfigAuditFileLock(func() error {
		events, err := readConfigActivationAuditRawUnlocked()
		if err != nil {
			return fmt.Errorf("refuse to append to invalid audit history: %w", err)
		}
		integrity, err := verifyConfigurationAuditEvents(events)
		if err != nil {
			return fmt.Errorf("verify existing configuration audit history: %w", err)
		}
		if integrity["valid"] != true {
			return fmt.Errorf("refuse to append: existing configuration audit chain is invalid (%v)", integrity["reason"])
		}
		if len(events) > 0 {
			last := events[len(events)-1]
			if last.EventHash != "" {
				calculated, hashErr := auditEventHash(last)
				if hashErr != nil {
					return fmt.Errorf("calculate previous audit event hash: %w", hashErr)
				}
				if calculated != last.EventHash {
					return fmt.Errorf("refuse to append: previous audit event hash is invalid")
				}
				event.PreviousEventHash = last.EventHash
			} else {
				// Legacy records have no stored digest; calculate a one-way anchor.
				event.PreviousEventHash, err = auditEventHash(last)
				if err != nil {
					return fmt.Errorf("calculate legacy audit anchor: %w", err)
				}
			}
		}

		event.EventHash, err = auditEventHash(event)
		if err != nil {
			return fmt.Errorf("calculate configuration audit event hash: %w", err)
		}
		encoded, err := json.Marshal(event)
		if err != nil {
			return fmt.Errorf("encode configuration audit event: %w", err)
		}
		if len(encoded) > maxConfigAuditRecordBytes {
			return fmt.Errorf("configuration audit event exceeds %d bytes", maxConfigAuditRecordBytes)
		}
		encoded = append(encoded, '\n')

		file, err := os.OpenFile(configActivationAuditPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("open configuration audit log: %w", err)
		}
		defer file.Close()
		if err := file.Chmod(0600); err != nil {
			return fmt.Errorf("restrict configuration audit log permissions: %w", err)
		}
		for written := 0; written < len(encoded); {
			n, writeErr := file.Write(encoded[written:])
			written += n
			if writeErr != nil {
				return fmt.Errorf("append configuration audit event: %w", writeErr)
			}
			if n == 0 {
				return io.ErrShortWrite
			}
		}
		if err := file.Sync(); err != nil {
			return fmt.Errorf("sync configuration audit log: %w", err)
		}
		return nil
	})
}

