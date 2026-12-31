package config

import (
	"fmt"
	"net"
	"strings"
)

func validateTrustedProxyCIDRs(values []string) error {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			return fmt.Errorf("security.trustedProxyCIDRs must not contain empty entries")
		}
		if _, _, err := net.ParseCIDR(value); err != nil {
			return fmt.Errorf("security.trustedProxyCIDRs contains invalid CIDR %q: %w", value, err)
		}
	}
	return nil
}
