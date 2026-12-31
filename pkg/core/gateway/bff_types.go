package gateway

import (
	"net/http"
	"sync"
	"time"
	"github.com/bhangun/iket/pkg/config"
)

const defaultBFFStepTimeout = 5 * time.Second

type bffRequestBodyCacheContextKey struct{}

type bffRequestBodyCache struct {
	bodyOnce sync.Once
	body     []byte
	bodyErr  error

	jsonOnce sync.Once
	jsonBody interface{}
	jsonErr  error
}

type bffStepResult struct {
	name           string
	method         string
	upstreamHost   string
	upstreamPath   string
	attempts       int
	cacheHit       bool
	cacheStale     bool
	coalesced      bool
	fallback       bool
	skipped        bool
	successful     bool
	statusCode     int
	header         http.Header
	body           []byte
	jsonBody       interface{}
	err            error
	durationMillis int64
}

type bffResultsSummary struct {
	partial      bool
	degraded     bool
	totalSteps   int
	completed    []string
	failedSteps  []string
	skippedSteps []string
	errors       map[string]string
}

type bffStepExecution struct {
	step config.BFFStepConfig
	done chan struct{}
}
