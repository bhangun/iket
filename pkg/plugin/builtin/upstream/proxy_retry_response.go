package upstream

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
)

const maxRetryResponseBufferBytes = 1 << 20

// retryResponseWriter buffers a response only while it remains below the retry
// threshold. Once the threshold is crossed or the response is flushed, it
// commits and streams the response, preventing unbounded memory use.
type retryResponseWriter struct {
	destination http.ResponseWriter
	header      http.Header
	body        bytes.Buffer
	status      int
	bufferLimit int
	committed   bool
	hijacked    bool
	overflow    bool
}

func newRetryResponseWriter(destination http.ResponseWriter) *retryResponseWriter {
	return newRetryResponseWriterWithLimit(destination, maxRetryResponseBufferBytes)
}

func newRetryResponseWriterWithLimit(destination http.ResponseWriter, bufferLimit int) *retryResponseWriter {
	if bufferLimit <= 0 {
		bufferLimit = maxRetryResponseBufferBytes
	}
	return &retryResponseWriter{
		destination: destination,
		header:      make(http.Header),
		bufferLimit: bufferLimit,
	}
}

func (w *retryResponseWriter) Header() http.Header {
	return w.header
}

func (w *retryResponseWriter) WriteHeader(status int) {
	if w.status == 0 && !w.committed {
		w.status = status
	}
}

func (w *retryResponseWriter) Write(body []byte) (int, error) {
	if w.committed {
		return w.destination.Write(body)
	}
	if int64(w.body.Len())+int64(len(body)) <= int64(w.bufferLimit) {
		return w.body.Write(body)
	}

	w.overflow = true
	if err := w.commit(); err != nil {
		return 0, err
	}
	return w.destination.Write(body)
}

// Flush commits the response because a flushed response can no longer be
// safely retried without duplicating bytes already observed by the client.
func (w *retryResponseWriter) Flush() {
	w.overflow = true
	if err := w.commit(); err != nil {
		return
	}
	if flusher, ok := w.destination.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Hijack preserves HTTP protocol upgrades (for example WebSocket) when the
// underlying server response writer supports connection hijacking. ReverseProxy
// writes the 101 response directly to the returned buffered connection, so do
// not commit the retry buffer first: WriteHeader(101) would commit the ordinary
// HTTP response and make the underlying connection impossible to hijack.
func (w *retryResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := w.destination.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying response writer does not support hijacking")
	}
	conn, readWriter, err := hijacker.Hijack()
	if err != nil {
		return nil, nil, err
	}
	w.hijacked = true
	return conn, readWriter, nil
}

func (w *retryResponseWriter) responseStatus() int {
	if w.hijacked {
		return http.StatusSwitchingProtocols
	}
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}

func (w *retryResponseWriter) commit() error {
	if w.hijacked || w.committed {
		return nil
	}
	copyHeaders(w.destination.Header(), w.header)
	w.destination.WriteHeader(w.responseStatus())
	w.committed = true
	if w.body.Len() == 0 {
		return nil
	}
	_, err := w.body.WriteTo(w.destination)
	return err
}

func copyHeaders(destination, source http.Header) {
	for key, values := range source {
		destination[key] = append([]string(nil), values...)
	}
}
