package api

import (
	"fmt"
	"strings"
	"time"
)

const managementInstanceIdentityRecordID = "current"

type managementInstanceIdentityRecord struct {
	ID         string    `json:"id"`
	InstanceID string    `json:"instance_id"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func (api *ManagementAPI) getOrCreateInstanceIdentity() (*managementInstanceIdentityRecord, error) {
	if api != nil {
		api.mu.Lock()
		defer api.mu.Unlock()
	}
	return getOrCreateInstanceIdentityWithStore(api.effectiveAdminStore())
}

func getOrCreateInstanceIdentityWithStore(store AdminStore) (*managementInstanceIdentityRecord, error) {
	store = adminStoreOrDefault(store)

	record, err := readAdminJSONRecordValue[managementInstanceIdentityRecord](
		store,
		AdminCollectionInstanceIdentity,
		managementInstanceIdentityRecordID,
	)
	if err == nil && strings.TrimSpace(record.InstanceID) != "" {
		record.InstanceID = strings.TrimSpace(record.InstanceID)
		return record, nil
	}
	if err != nil && !isAdminRecordNotFound(err) {
		return nil, err
	}

	id, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	record = &managementInstanceIdentityRecord{
		ID:         managementInstanceIdentityRecordID,
		InstanceID: fmt.Sprintf("iket-%s", id),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if _, err := store.WriteJSONRecord(AdminCollectionInstanceIdentity, managementInstanceIdentityRecordID, record); err != nil {
		return nil, err
	}
	return record, nil
}
