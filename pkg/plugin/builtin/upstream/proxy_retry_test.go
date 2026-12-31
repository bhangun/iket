package upstream

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/bhangun/iket/pkg/logging"
)

func newRetryTestPlugin(t *testing.T, retries int) *UpstreamProxyPlugin {
	t.Helper()
	plugin := NewUpstreamProxyPlugin(logging.NewLogger(false))
	if err := plugin.Initialize(map[string]interface{}{
		"enabled":     true,
		"max_retries": float64(retries),
	}); err != nil {
		t.Fatalf("initialize proxy: %v", err)
	}
	t.Cleanup(func() { _ = plugin.Close() })
	return plugin
}

func proxyTarget(t *testing.T, server *httptest.Server) *url.URL {
	t.Helper()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return target
}

func TestProxyRetriesBeforeCommittingRetryableResponse(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "temporary failure")
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "recovered")
	}))
	defer upstream.Close()

	plugin := newRetryTestPlugin(t, 1)
	exec := engine.NewExecutionContext(context.Background(), "retry-1", "", "route-retry")
	request := httptest.NewRequest(http.MethodGet, "/resource", nil)
	response := httptest.NewRecorder()

	if err := plugin.proxyRequest(exec, response, request, proxyTarget(t, upstream)); err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected two upstream attempts, got %d", calls.Load())
	}
	if response.Code != http.StatusOK || response.Body.String() != "recovered" {
		t.Fatalf("client received intermediate retry response: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestProxyDoesNotReplayOneShotRequestBody(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "unavailable")
	}))
	defer upstream.Close()

	plugin := newRetryTestPlugin(t, 3)
	exec := engine.NewExecutionContext(context.Background(), "retry-2", "", "route-retry")
	request := httptest.NewRequest(http.MethodPost, "/resource", strings.NewReader("payload"))
	response := httptest.NewRecorder()

	if err := plugin.proxyRequest(exec, response, request, proxyTarget(t, upstream)); err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("one-shot request body was replayed: attempts=%d", calls.Load())
	}
	if response.Code != http.StatusServiceUnavailable || response.Body.String() != "unavailable" {
		t.Fatalf("unexpected final response: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestProxyDoesNotRetryReplayablePost(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "unavailable")
	}))
	defer upstream.Close()

	plugin := newRetryTestPlugin(t, 3)
	exec := engine.NewExecutionContext(context.Background(), "retry-post", "", "route-retry")
	request := httptest.NewRequest(http.MethodPost, "/resource", strings.NewReader("replayable payload"))
	// httptest.NewRequest models an inbound server request and intentionally
	// does not populate GetBody. Supply the explicit replay contract here so
	// this test proves the method guard, not the one-shot-body guard.
	request.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("replayable payload")), nil
	}
	if request.GetBody == nil {
		t.Fatal("test requires a replayable request body")
	}
	response := httptest.NewRecorder()

	if err := plugin.proxyRequest(exec, response, request, proxyTarget(t, upstream)); err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("non-idempotent POST was retried: attempts=%d", calls.Load())
	}
}

func TestProxyStopsRetryingAndStreamsOversizedResponse(t *testing.T) {
	var calls atomic.Int32
	payload := strings.Repeat("x", maxRetryResponseBufferBytes+128)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, payload)
	}))
	defer upstream.Close()

	plugin := newRetryTestPlugin(t, 3)
	exec := engine.NewExecutionContext(context.Background(), "retry-large", "", "route-retry")
	response := httptest.NewRecorder()

	if err := plugin.proxyRequest(exec, response, httptest.NewRequest(http.MethodGet, "/resource", nil), proxyTarget(t, upstream)); err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("oversized response should disable retries: attempts=%d", calls.Load())
	}
	if response.Code != http.StatusServiceUnavailable || response.Body.String() != payload {
		t.Fatalf("oversized response was not delivered intact: status=%d bytes=%d", response.Code, response.Body.Len())
	}
}

func TestBoundedRetryCount(t *testing.T) {
	if got, err := boundedRetryCount(-1); err == nil || got != 0 {
		t.Fatalf("negative retries should fail, got count=%d err=%v", got, err)
	}
	if got, err := boundedRetryCount(100); err != nil || got != maxConfiguredRetries {
		t.Fatalf("excessive retries should be capped, got count=%d err=%v", got, err)
	}
	if got, err := boundedRetryCount(2); err != nil || got != 2 {
		t.Fatalf("valid retries changed: count=%d err=%v", got, err)
	}
}

func TestRetrySafeMethod(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete} {
		if !retrySafeMethod(method) {
			t.Errorf("%s should be retry-safe", method)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPatch, "CONNECT"} {
		if retrySafeMethod(method) {
			t.Errorf("%s must not be retried automatically", method)
		}
	}
}

func TestProxyReturnsFinalRetryableResponseAfterExhaustion(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "upstream unavailable")
	}))
	defer upstream.Close()

	plugin := newRetryTestPlugin(t, 1)
	exec := engine.NewExecutionContext(context.Background(), "retry-3", "", "route-retry")
	response := httptest.NewRecorder()

	if err := plugin.proxyRequest(exec, response, httptest.NewRequest(http.MethodGet, "/resource", nil), proxyTarget(t, upstream)); err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected retry exhaustion after two attempts, got %d", calls.Load())
	}
	if response.Code != http.StatusBadGateway || response.Body.String() != "upstream unavailable" {
		t.Fatalf("unexpected final response: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestProxyStopsAndDoesNotCommitResponseWhenClientCancelsUpstream(t *testing.T) {
	started := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer upstream.Close()

	plugin := newRetryTestPlugin(t, 3)
	requestCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "/resource", nil).WithContext(requestCtx)
	response := httptest.NewRecorder()
	exec := engine.NewExecutionContext(requestCtx, "retry-canceled", "", "route-retry")
	done := make(chan error, 1)
	go func() {
		done <- plugin.proxyRequest(exec, response, request, proxyTarget(t, upstream))
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream request did not start")
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context cancellation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not stop after request cancellation")
	}
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("canceled request must not commit a synthetic response: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestRetryBackoffReturnsPromptlyWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	err := waitRetryBackoff(ctx, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context cancellation, got %v", err)
	}
	if elapsed := time.Since(started); elapsed > 50*time.Millisecond {
		t.Fatalf("canceled backoff did not stop promptly: %s", elapsed)
	}
}

func TestProxyReturnsGatewayResponseForTransportFailure(t *testing.T) {
	plugin := newRetryTestPlugin(t, 0)
	exec := engine.NewExecutionContext(context.Background(), "retry-transport-error", "", "route-retry")
	unreachable, err := url.Parse("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()

	if err := plugin.proxyRequest(exec, response, httptest.NewRequest(http.MethodGet, "/resource", nil), unreachable); err != nil {
		t.Fatalf("handled transport failure should be returned as an HTTP response, got plugin error: %v", err)
	}
	if response.Code != http.StatusBadGateway {
		t.Fatalf("expected gateway 502, got %d", response.Code)
	}
	if status, ok := exec.GetState("upstream_status"); !ok || status != http.StatusBadGateway {
		t.Fatalf("expected upstream status state 502, got %v (present=%v)", status, ok)
	}
}

type hijackTestResponseWriter struct {
	header   http.Header
	status   int
	conn     net.Conn
	hijacked bool
}

func (w *hijackTestResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *hijackTestResponseWriter) WriteHeader(status int) {
	w.status = status
}

func (w *hijackTestResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return len(body), nil
}

func (w *hijackTestResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	server, client := net.Pipe()
	w.conn = client
	w.hijacked = true
	return server, bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server)), nil
}

func TestRetryResponseWriterPreservesHijackForProtocolUpgrade(t *testing.T) {
	destination := &hijackTestResponseWriter{}
	writer := newRetryResponseWriter(destination)
	writer.Header().Set("Upgrade", "websocket")
	writer.WriteHeader(http.StatusSwitchingProtocols)

	conn, _, err := writer.Hijack()
	if err != nil {
		t.Fatalf("hijack response: %v", err)
	}
	defer conn.Close()
	defer destination.conn.Close()

	if !destination.hijacked {
		t.Fatal("expected underlying connection to be hijacked")
	}
	if destination.status != 0 {
		t.Fatalf("expected 101 response to be written through the hijacked connection, got ordinary response status %d", destination.status)
	}
	if got := destination.header.Get("Upgrade"); got != "" {
		t.Fatalf("expected upgrade response headers not to be committed through the ordinary writer, got %q", got)
	}
	if got := writer.responseStatus(); got != http.StatusSwitchingProtocols {
		t.Fatalf("hijacked response status = %d, want 101", got)
	}
	if err := writer.commit(); err != nil {
		t.Fatalf("commit after hijack: %v", err)
	}
	if destination.status != 0 {
		t.Fatalf("commit after hijack wrote ordinary HTTP status %d", destination.status)
	}
}

func TestRetryResponseWriterHijackFailsWhenUnsupported(t *testing.T) {
	destination := httptest.NewRecorder()
	writer := newRetryResponseWriter(destination)
	writer.WriteHeader(http.StatusSwitchingProtocols)

	if _, _, err := writer.Hijack(); err == nil {
		t.Fatal("expected hijack to fail when underlying writer does not support it")
	}
	if destination.Code != 200 {
		t.Fatalf("unsupported hijack must not commit a response, got status %d", destination.Code)
	}
}

