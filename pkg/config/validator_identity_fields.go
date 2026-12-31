package config

import (
	"net/url"
	"sort"
	"strings"

	"github.com/bhangun/iket/pkg/core/errors"
)

type validationStringField struct {
	Name  string
	Value string
}

type validationStringSliceField struct {
	Name   string
	Values []string
}

func validateOptionalURLFields(parentField string, fields []validationStringField) error {
	for _, field := range fields {
		if value := strings.TrimSpace(field.Value); value != "" {
			if _, err := url.ParseRequestURI(value); err != nil {
				return errors.NewValidationError(parentField+"."+field.Name, "must be a valid URL")
			}
		}
	}
	return nil
}

func validateStringSliceFields(parentField string, fields []validationStringSliceField, messageForField func(string) string) error {
	for _, field := range fields {
		for _, value := range field.Values {
			if strings.TrimSpace(value) == "" {
				return errors.NewValidationError(parentField+"."+field.Name, messageForField(field.Name))
			}
		}
	}
	return nil
}

func validateOptionalNonBlankStringFields(parentField string, fields []validationStringField) error {
	for _, field := range fields {
		if strings.TrimSpace(field.Value) == "" && field.Value != "" {
			return errors.NewValidationError(parentField+"."+field.Name, field.Name+" must not be blank")
		}
	}
	return nil
}

func sortedStringMapKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
