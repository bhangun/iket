package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	coregeoip "github.com/bhangun/iket/pkg/core/geoip"
	"github.com/bhangun/iket/pkg/logging"
	"github.com/bhangun/iket/pkg/plugin"
)

func TestGeoIPResolverReadsTrustedHeaders(t *testing.T) {
	resolver := &geoIPResolver{config: config.GeoIPConfig{
		Enabled:  true,
		Provider: config.GeoIPProviderTrustedHeaders,
		TrustedHeaders: config.GeoIPTrustedHeadersConfig{
			Country:      []string{"X-Test-Country"},
			Region:       []string{"X-Test-Region"},
			City:         []string{"X-Test-City"},
			ASN:          []string{"X-Test-ASN"},
			Organization: []string{"X-Test-Org"},
		},
	}}
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("X-Test-Country", "ID")
	req.Header.Set("X-Test-Region", "JK")
	req.Header.Set("X-Test-City", "Jakarta")
	req.Header.Set("X-Test-ASN", "17974")
	req.Header.Set("X-Test-Org", "Example Net")

	info, ok := resolver.Resolve(req, "203.0.113.10")
	if !ok {
		t.Fatal("expected trusted header geoip info")
	}
	if info.Country != "ID" || info.Region != "JK" || info.City != "Jakarta" || info.ASN != "17974" || info.Organization != "Example Net" {
		t.Fatalf("unexpected geoip info: %+v", info)
	}
	if info.Source != config.GeoIPProviderTrustedHeaders {
		t.Fatalf("expected trusted_headers source, got %q", info.Source)
	}
}

func TestGeoIPTemplateProjectsTrustedHeaderToUpstream(t *testing.T) {
	var seenCountry string
	var seenSource string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenCountry = r.Header.Get("X-Iket-Geo-Country")
		seenSource = r.Header.Get("X-Iket-Geo-Source")
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			GeoIP: config.GeoIPConfig{
				Enabled:  true,
				Provider: config.GeoIPProviderTrustedHeaders,
				TrustedHeaders: config.GeoIPTrustedHeadersConfig{
					Country: []string{"CF-IPCountry"},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:    "/orders",
					Methods: []string{"GET"},
					RequestHeaders: map[string]string{
						"X-Iket-Geo-Country": "{{geo.country}}",
						"X-Iket-Geo-Source":  "{{geo.source}}",
					},
					Backends: []config.Backend{{URLPattern: "/"}},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("CF-IPCountry", "ID")
	rec := httptest.NewRecorder()

	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 proxied response, got %d", rec.Code)
	}
	if seenCountry != "ID" {
		t.Fatalf("expected upstream geo country ID, got %q", seenCountry)
	}
	if seenSource != config.GeoIPProviderTrustedHeaders {
		t.Fatalf("expected upstream geo source trusted_headers, got %q", seenSource)
	}
}

func TestGeoIPPolicyRejectsProxyRoute(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			GeoIP: config.GeoIPConfig{
				Enabled:  true,
				Provider: config.GeoIPProviderTrustedHeaders,
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:    "/orders",
					Methods: []string{"GET"},
					GeoIPPolicy: &config.GeoIPPolicyConfig{
						AllowedCountries: []string{"ID"},
					},
					Backends: []config.Backend{{URLPattern: "/"}},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("CF-IPCountry", "US")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected geoip policy 403, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get(policyHitHeader); got != "geoip_policy" {
		t.Fatalf("expected geoip policy hit header, got %q", got)
	}
	if upstreamCalled {
		t.Fatal("expected upstream not to be called when geoip policy rejects")
	}
}

func TestGeoIPPolicyAuditModeAllowsProxyRouteAndRecordsHit(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{Port: 8080},
		Security: config.SecurityConfig{
			GeoIP: config.GeoIPConfig{
				Enabled:  true,
				Provider: config.GeoIPProviderTrustedHeaders,
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: upstream.URL,
				Routes: []config.RouterConfig{{
					Path:    "/orders",
					Methods: []string{"GET"},
					GeoIPPolicy: &config.GeoIPPolicyConfig{
						Mode:             config.GeoIPPolicyModeAudit,
						AllowedCountries: []string{"ID"},
					},
					Backends: []config.Backend{{URLPattern: "/"}},
				}},
			}},
		}},
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false)}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	req.Header.Set("CF-IPCountry", "US")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected audit mode to allow request, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get(policyHitHeader); got != "" {
		t.Fatalf("expected no policy hit response header in audit mode, got %q", got)
	}
	if !upstreamCalled {
		t.Fatal("expected upstream to be called in audit mode")
	}
	summary := gw.PolicyHitSummary()
	if summary.Total != 1 {
		t.Fatalf("expected one audit policy hit, got %#v", summary)
	}
	if len(summary.Reasons) != 1 || summary.Reasons[0].Reason != geoIPPolicyAuditReason || summary.Reasons[0].Count != 1 {
		t.Fatalf("expected geoip audit policy hit summary, got %#v", summary.Reasons)
	}
}

func TestGeoIPTemplateAvailableToBFF(t *testing.T) {
	var seenStepCountry string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenStepCountry = r.Header.Get("X-Iket-Geo-Country")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := bffTestConfig(config.RouterConfig{
		Path:     "/app",
		Method:   http.MethodGet,
		Protocol: "bff",
		BFF: &config.BFFConfig{
			Steps: []config.BFFStepConfig{{
				Name: "profile",
				URL:  upstream.URL + "/profile",
				Headers: map[string]string{
					"X-Iket-Geo-Country": "{{geo.country}}",
				},
			}},
			ResponseFields: map[string]string{
				"geo.country": "{{geo.country}}",
				"geo.source":  "{{geo.source}}",
			},
		},
	})
	cfg.Security.GeoIP = config.GeoIPConfig{
		Enabled:  true,
		Provider: config.GeoIPProviderTrustedHeaders,
		TrustedHeaders: config.GeoIPTrustedHeadersConfig{
			Country: []string{"CF-IPCountry"},
		},
	}
	gw := newBFFTestGateway(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/app", nil)
	req.Header.Set("CF-IPCountry", "ID")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if seenStepCountry != "ID" {
		t.Fatalf("expected BFF step geo country ID, got %q", seenStepCountry)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	geo := payload["geo"].(map[string]interface{})
	if geo["country"] != "ID" || geo["source"] != config.GeoIPProviderTrustedHeaders {
		t.Fatalf("expected BFF geo fields, got %#v", geo)
	}
}

func TestGeoIPPolicyRejectsBFFRouteBeforeSteps(t *testing.T) {
	upstreamCalled := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := bffTestConfig(config.RouterConfig{
		Path:     "/app",
		Method:   http.MethodGet,
		Protocol: "bff",
		GeoIPPolicy: &config.GeoIPPolicyConfig{
			AllowedCountries: []string{"ID"},
		},
		BFF: &config.BFFConfig{
			Steps: []config.BFFStepConfig{{
				Name: "profile",
				URL:  upstream.URL + "/profile",
			}},
			ResponseFields: map[string]string{
				"ok": "{{steps.profile.json.ok}}",
			},
		},
	})
	cfg.Security.GeoIP = config.GeoIPConfig{
		Enabled:  true,
		Provider: config.GeoIPProviderTrustedHeaders,
	}
	gw := newBFFTestGateway(t, cfg)

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/app", nil)
	req.Header.Set("CF-IPCountry", "US")
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected geoip policy 403, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get(policyHitHeader); got != "geoip_policy" {
		t.Fatalf("expected geoip policy hit header, got %q", got)
	}
	if upstreamCalled {
		t.Fatal("expected BFF steps not to execute when geoip policy rejects")
	}
}

func TestGeoIPPluginProviderAvailableToBFF(t *testing.T) {
	var seenStepCity string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenStepCity = r.Header.Get("X-Iket-Geo-City")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := bffTestConfig(config.RouterConfig{
		Path:     "/app",
		Method:   http.MethodGet,
		Protocol: "bff",
		BFF: &config.BFFConfig{
			Steps: []config.BFFStepConfig{{
				Name: "profile",
				URL:  upstream.URL + "/profile",
				Headers: map[string]string{
					"X-Iket-Geo-City": "{{geo.city}}",
				},
			}},
			ResponseFields: map[string]string{
				"geo.country": "{{geo.country}}",
				"geo.city":    "{{geo.city}}",
				"geo.source":  "{{geo.source}}",
			},
		},
	})
	cfg.Security.GeoIP = config.GeoIPConfig{
		Enabled:  true,
		Provider: config.GeoIPProviderPlugin,
		Plugin:   "test_geoip",
	}

	provider := &testGeoIPProviderPlugin{
		info: coregeoip.Info{
			Country: "ID",
			City:    "Jakarta",
			Source:  "test_geoip",
		},
	}
	registry := plugin.NewRegistry()
	if err := registry.Register(provider); err != nil {
		t.Fatalf("failed to register test geoip provider: %v", err)
	}
	gw, err := NewGateway(Dependencies{Config: cfg, Logger: logging.NewLogger(false), Registry: registry}, "test")
	if err != nil {
		t.Fatalf("failed to create gateway: %v", err)
	}
	if err := gw.Initialize(); err != nil {
		t.Fatalf("failed to initialize gateway: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/app", nil)
	rec := httptest.NewRecorder()
	gw.GetRouter().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if seenStepCity != "Jakarta" {
		t.Fatalf("expected BFF step geo city Jakarta, got %q", seenStepCity)
	}
	if !provider.initialized {
		t.Fatal("expected provider to be initialized")
	}
	if enabled, ok := provider.config["enabled"].(bool); !ok || !enabled {
		t.Fatalf("expected provider config to be enabled, got %#v", provider.config["enabled"])
	}

	var payload map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json response: %v", err)
	}
	geo := payload["geo"].(map[string]interface{})
	if geo["country"] != "ID" || geo["city"] != "Jakarta" || geo["source"] != "test_geoip" {
		t.Fatalf("expected BFF geo fields from plugin provider, got %#v", geo)
	}
}

type testGeoIPProviderPlugin struct {
	info        coregeoip.Info
	config      map[string]interface{}
	initialized bool
	closed      bool
}

func (p *testGeoIPProviderPlugin) Name() string {
	return "test_geoip"
}

func (p *testGeoIPProviderPlugin) Initialize(config map[string]interface{}) error {
	p.initialized = true
	p.config = make(map[string]interface{}, len(config))
	for key, value := range config {
		p.config[key] = value
	}
	return nil
}

func (p *testGeoIPProviderPlugin) Lookup(_ *http.Request, _ string) (coregeoip.Info, bool, error) {
	if p.info.Empty() {
		return coregeoip.Info{}, false, nil
	}
	return p.info, true, nil
}

func (p *testGeoIPProviderPlugin) Close() error {
	p.closed = true
	return nil
}
