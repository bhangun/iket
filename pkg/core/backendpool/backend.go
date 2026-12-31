// Package backendpool provides runtime-independent backend selection contracts.
package backendpool

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxBackendCandidates bounds per-route selection and health-permit work.
const MaxBackendCandidates = 128

var (
	ErrNoBackends = errors.New("backend pool has no eligible backends")
	ErrInvalidBackend = errors.New("invalid backend descriptor")
)

// Backend is the stable, runtime-independent identity and destination of an
// upstream target. ID must remain stable when Endpoint changes.
type Backend struct {
	ID string
	Endpoint string
	Weight int
	HealthPolicy *HealthPolicyOverride
	HealthCheck *HealthCheckConfig
}

// HealthCheckConfig describes an optional active HTTP health probe.
// The upstream plugin owns scheduling and network I/O; backendpool only carries
// the immutable configuration through compilation.
type HealthCheckConfig struct {
	Path string
	Interval time.Duration
	Timeout time.Duration
}

// HealthPolicyOverride contains optional per-backend circuit settings.
// Nil fields inherit the upstream plugin's default policy.
type HealthPolicyOverride struct {
	FailureThreshold *int
	Cooldown *time.Duration
	HalfOpenMaxRequests *int
	RecoverySuccessThreshold *int
}

// Selector chooses one backend from a configured candidate set.
type Selector interface { Select(backends []Backend) (Backend, error) }

func validate(backends []Backend) ([]Backend, error) {
	if len(backends) == 0 { return nil, ErrNoBackends }
	if len(backends) > MaxBackendCandidates {
		return nil, fmt.Errorf("%w: candidate count %d exceeds maximum %d", ErrInvalidBackend, len(backends), MaxBackendCandidates)
	}
	candidates := make([]Backend, len(backends))
	seen := make(map[string]struct{}, len(backends))
	for i, backend := range backends {
		backend.ID = strings.TrimSpace(backend.ID)
		backend.Endpoint = strings.TrimSpace(backend.Endpoint)
		if backend.ID == "" || backend.Endpoint == "" || backend.Weight < 0 {
			return nil, fmt.Errorf("%w: backend at index %d requires ID and endpoint and a non-negative weight", ErrInvalidBackend, i)
		}
		if _, exists := seen[backend.ID]; exists { return nil, fmt.Errorf("%w: duplicate backend ID %q", ErrInvalidBackend, backend.ID) }
		seen[backend.ID] = struct{}{}
		if backend.Weight == 0 { backend.Weight = 1 }
		candidates[i] = backend
	}
	return candidates, nil
}
