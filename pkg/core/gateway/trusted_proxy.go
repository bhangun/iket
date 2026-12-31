package gateway

import (
	"fmt"
	"net"
	"strings"
)

func parseTrustedProxyCIDRs(values []string) ([]*net.IPNet, error) {
	return clientip.ParseCIDRs(values)
}
