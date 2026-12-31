package upstream

import (
	"net"
	"net/url"
	"strings"
	"sync"
)

const maxTrackedUpstreamHosts = 1024

// upstreamAuthorityKey normalizes DNS case and default ports so equivalent
// upstream URLs cannot bypass the same bulkhead by spelling the authority
// differently (for example, example.com and example.com:80).
func upstreamAuthorityKey(upstream *url.URL) string {
	if upstream == nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(upstream.Hostname()), ".")
	if host == "" {
		return ""
	}
	port := upstream.Port()
	if port == "" {
		switch strings.ToLower(upstream.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	if port == "" {
		return host
	}
	return net.JoinHostPort(host, port)
}

// hostAdmission is a bounded, process-local bulkhead. It deliberately rejects
// excess work instead of queueing requests or retaining arbitrary host keys.
type hostAdmission struct {
	mu            sync.Mutex
	limit         int
	maxHosts      int
	active        int
	rejected                  uint64
	rejectedCapacity          uint64
	rejectedRegistryCapacity  uint64
	rejectedInvalidAuthority  uint64
	hosts                     map[string]int
}

func newHostAdmission(limit, maxHosts int) *hostAdmission {
	if limit <= 0 {
		limit = 100
	}
	if maxHosts <= 0 {
		maxHosts = maxTrackedUpstreamHosts
	}
	return &hostAdmission{
		limit:    limit,
		maxHosts: maxHosts,
		hosts:    make(map[string]int),
	}
}

// TryAcquire reserves one slot for a normalized configured upstream authority.
// Host keys are retained only up to maxHosts; an unseen host is rejected when
// that bound is reached, preventing unbounded map growth.
func (a *hostAdmission) TryAcquire(authority string) (func(), bool) {
	if a == nil {
		return func() {}, true
	}
	key := strings.ToLower(strings.TrimSpace(authority))
	if key == "" {
		a.mu.Lock()
		a.rejected++
		a.rejectedInvalidAuthority++
		a.mu.Unlock()
		return nil, false
	}

	a.mu.Lock()
	if _, exists := a.hosts[key]; !exists && len(a.hosts) >= a.maxHosts {
		a.rejected++
		a.rejectedRegistryCapacity++
		a.mu.Unlock()
		return nil, false
	}
	if a.hosts[key] >= a.limit {
		a.rejected++
		a.rejectedCapacity++
		a.mu.Unlock()
		return nil, false
	}
	a.hosts[key]++
	a.active++
	a.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			if a.hosts[key] > 1 {
				a.hosts[key]--
			} else {
				delete(a.hosts, key)
			}
			a.active--
			a.mu.Unlock()
		})
	}, true
}

func (a *hostAdmission) SetLimit(limit int) {
	if a == nil || limit <= 0 {
		return
	}
	a.mu.Lock()
	a.limit = limit
	a.mu.Unlock()
}

// Snapshot intentionally omits hostnames. The counters are aggregate and safe
// for operational diagnostics without exposing upstream topology.
func (a *hostAdmission) Snapshot() map[string]int {
	if a == nil {
		return map[string]int{"limit": 0, "tracked_hosts": 0, "active": 0, "rejected": 0, "rejected_capacity": 0, "rejected_registry_capacity": 0, "rejected_invalid_authority": 0}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return map[string]int{
		"limit":         a.limit,
		"tracked_hosts": len(a.hosts),
		"active":        a.active,
		"rejected":                   int(a.rejected),
		"rejected_capacity":           int(a.rejectedCapacity),
		"rejected_registry_capacity":  int(a.rejectedRegistryCapacity),
		"rejected_invalid_authority":  int(a.rejectedInvalidAuthority),
	}
}
