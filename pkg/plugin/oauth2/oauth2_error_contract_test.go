package oauth2

import (
	"net/http/httptest"
	"path/filepath"
	"testing"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"github.com/bhangun/iket/pkg/core/errors/errortest"
)

func TestOAuth2PluginHelpersReturnTypedCodes(t *testing.T) {
	t.Run("initialize missing introspect url", func(t *testing.T) {
		p := &OAuth2Plugin{}
		err := p.Initialize(map[string]interface{}{
			"enabled":       true,
			"client_id":     "client",
			"client_secret": "secret",
		})
		errortest.AssertBadRequest(t, err, coreerrors.CodeRequiredFieldMissing)
	})

	t.Run("missing auth header", func(t *testing.T) {
		p := &OAuth2Plugin{enabled: true}
		_, err := p.validateToken(httptest.NewRequest("GET", "/", nil))
		errortest.AssertCodeAndStatus(t, err, coreerrors.CodeAuthenticationRequired, 401)
	})

	t.Run("health disabled", func(t *testing.T) {
		p := &OAuth2Plugin{}
		err := p.Health()
		errortest.AssertCodeAndStatus(t, err, coreerrors.CodePluginUnsupported, 501)
	})

	t.Run("initialize invalid client secret ref", func(t *testing.T) {
		tmpDir := t.TempDir()
		missing := filepath.Join(tmpDir, "missing.secret")
		p := &OAuth2Plugin{}
		err := p.Initialize(map[string]interface{}{
			"enabled":           true,
			"introspect_url":    "https://iam.example.test/introspect",
			"client_id":         "client",
			"client_secret_ref": "file:" + missing,
		})
		errortest.AssertCodeAndStatus(t, err, coreerrors.CodeConfigError, 500)
	})

	t.Run("initialize env client secret ref", func(t *testing.T) {
		t.Setenv("IKET_TEST_PLUGIN_OAUTH2_SECRET", "from-env")
		p := &OAuth2Plugin{}
		err := p.Initialize(map[string]interface{}{
			"enabled":           true,
			"introspect_url":    "https://iam.example.test/introspect",
			"client_id":         "client",
			"client_secret_ref": "env:IKET_TEST_PLUGIN_OAUTH2_SECRET",
		})
		if err != nil {
			t.Fatalf("expected env-backed client_secret_ref to initialize, got %v", err)
		}
	})
}
