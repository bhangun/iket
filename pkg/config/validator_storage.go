package config

import (
	"strings"

	"github.com/bhangun/iket/pkg/core/errors"
)

type StorageConfigRule struct{}

func (r *StorageConfigRule) Validate(cfg *Config) error {
	mode := cfg.Storage.EffectiveMode()
	definition, ok := storageModeDefinitionFor(mode)
	if !ok {
		return errors.NewValidationError("storage.mode", "storage mode must be one of: "+strings.Join(KnownStorageModes(), ", "))
	}
	if definition.Validate != nil {
		return definition.Validate(cfg.Storage)
	}
	return nil
}
