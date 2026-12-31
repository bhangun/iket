package gateway

import (
	"net"

	"github.com/bhangun/iket/pkg/core/clientip"
)

func parseTrustedProxyCIDRs(values []string) ([]*net.IPNet, error) {
	return clientip.ParseCIDRs(values)
}
