package upstream

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/core/backendpool"
	"github.com/bhangun/iket/pkg/core/engine"
	"github.com/gorilla/websocket"
)

func TestProxyPreservesWebSocketUpgradeEndToEnd(t *testing.T) {
	upgrader := websocket.Upgrader{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := strings.ToLower(r.Header.Get("Upgrade")); got != "websocket" {
			t.Errorf("upstream did not receive websocket upgrade header: %q", got)
			http.Error(w, "missing upgrade header", http.StatusBadRequest)
			return
		}
		connection, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer connection.Close()
		for {
			messageType, payload, err := connection.ReadMessage()
			if err != nil {
				return
			}
			if err := connection.WriteMessage(messageType, payload); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()

	plugin := newRetryTestPlugin(t, 2)
	target := proxyTarget(t, upstream)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		execution := engine.NewExecutionContext(r.Context(), "websocket-upgrade", "", "route-websocket")
		if err := plugin.proxyRequest(execution, w, r, target); err != nil {
			http.Error(w, "gateway proxy failure", http.StatusBadGateway)
		}
	}))
	defer gateway.Close()

	websocketURL := "ws" + strings.TrimPrefix(gateway.URL, "http")
	connection, response, err := websocket.DefaultDialer.Dial(websocketURL+"/socket", nil)
	if err != nil {
		if response != nil {
			t.Fatalf("websocket upgrade failed: %v (HTTP %d)", err, response.StatusCode)
		}
		t.Fatalf("websocket upgrade failed: %v", err)
	}
	defer connection.Close()

	const message = "upgrade-survived-retry-wrapper"
	if err := connection.WriteMessage(websocket.TextMessage, []byte(message)); err != nil {
		t.Fatalf("write websocket message: %v", err)
	}
	messageType, payload, err := connection.ReadMessage()
	if err != nil {
		t.Fatalf("read websocket echo: %v", err)
	}
	if messageType != websocket.TextMessage || string(payload) != message {
		t.Fatalf("unexpected websocket echo: type=%d payload=%q", messageType, payload)
	}
}

func TestProxyBackendCandidatesPreserveWebSocketUpgrade(t *testing.T) {
	upgrader := websocket.Upgrader{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := upgrader.Upgrade(w, r, nil)
		if err != nil { return }
		defer connection.Close()
		for {
			messageType, payload, err := connection.ReadMessage()
			if err != nil { return }
			if err := connection.WriteMessage(messageType, payload); err != nil { return }
		}
	}))
	defer upstream.Close()

	plugin := newRetryTestPlugin(t, 2)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		execution := engine.NewExecutionContext(r.Context(), "websocket-backend-pool", "", "route-websocket-pool")
		_, err := plugin.proxyBackendCandidates(execution, w, r, []backendpool.Backend{{
			ID: "websocket-primary", Endpoint: upstream.URL, Weight: 1,
		}})
		if err != nil { http.Error(w, "gateway proxy failure", http.StatusBadGateway) }
	}))
	defer gateway.Close()

	websocketURL := "ws" + strings.TrimPrefix(gateway.URL, "http")
	connection, response, err := websocket.DefaultDialer.Dial(websocketURL+"/socket", nil)
	if err != nil {
		if response != nil { t.Fatalf("websocket backend-pool upgrade failed: %v (HTTP %d)", err, response.StatusCode) }
		t.Fatalf("websocket backend-pool upgrade failed: %v", err)
	}
	defer connection.Close()

	const message = "backend-pool-upgrade-survived"
	if err := connection.WriteMessage(websocket.TextMessage, []byte(message)); err != nil {
		t.Fatalf("write websocket message: %v", err)
	}
	messageType, payload, err := connection.ReadMessage()
	if err != nil { t.Fatalf("read websocket echo: %v", err) }
	if messageType != websocket.TextMessage || string(payload) != message {
		t.Fatalf("unexpected websocket echo: type=%d payload=%q", messageType, payload)
	}
}
