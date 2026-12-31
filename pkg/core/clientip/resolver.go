// Package clientip resolves request client addresses without trusting
// forwarding headers unless the direct network peer is explicitly trusted.
package clientip

import (
	"fmt"
	"net"
	"strings"
)

const maxForwardedHops = 32

// ParseCIDRs validates and deduplicates trusted proxy networks.
func ParseCIDRs(values []string) ([]*net.IPNet, error) {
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

// DirectPeerIP extracts only the direct socket peer. It never reads headers.
func DirectPeerIP(remoteAddr string) string {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	if ip := net.ParseIP(remoteAddr); ip != nil {
		return ip.String()
	}
	return remoteAddr
}

// Resolve uses X-Forwarded-For only when the direct peer is trusted. It walks
// the chain from right to left, skipping trusted proxy hops. Any malformed or
// oversized chain falls back to the direct peer.
func Resolve(remoteAddr string, forwarded []string, trusted []*net.IPNet) string {
	peer := DirectPeerIP(remoteAddr)
	peerIP := net.ParseIP(peer)
	if peerIP == nil || !isTrusted(peerIP, trusted) {
		return peer
	}
	if len(forwarded) == 0 {
		return peer
	}

	chain := make([]net.IP, 0, len(forwarded))
	for _, value := range forwarded {
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			ip := net.ParseIP(part)
			if ip == nil || len(chain) >= maxForwardedHops {
				return peer
			}
			chain = append(chain, ip)
		}
	}
	if len(chain) == 0 {
		return peer
	}

	current := peerIP
	for i := len(chain) - 1; i >= 0; i-- {
		if !isTrusted(current, trusted) {
			break
		}
		current = chain[i]
	}
	return current.String()
}

func isTrusted(ip net.IP, trusted []*net.IPNet) bool {
	for _, network := range trusted {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}
