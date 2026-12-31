package gateway

import (
	"fmt"
	"net"
	"strings"
)

func parseTrustedProxyCIDRs(values []string) ([]*net.IPNet, error) {
	networks := make([]*net.IPNet, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, fmt.Errorf("trusted proxy CIDR must not be empty")
		}
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", value, err)
		}
		if _, exists := seen[network.String()]; exists {
			continue
		}
		seen[network.String()] = struct{}{}
		networks = append(networks, network)
	}
	return networks, nil
}
