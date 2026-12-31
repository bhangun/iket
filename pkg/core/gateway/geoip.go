package gateway

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	coregeoip "github.com/bhangun/iket/pkg/core/geoip"
	"github.com/bhangun/iket/pkg/plugin"
)

const defaultGeoIPProviderPlugin = "geoip_mmdb"

type GeoIPInfo = coregeoip.Info

func geoIPValue(info GeoIPInfo, field string) string {
	return info.Value(field)
}

type geoIPResolver struct {
	config       config.GeoIPConfig
	provider     coregeoip.Provider
	providerName string
	ownsProvider bool
}

func newGeoIPResolver(cfg *config.Config, registry *plugin.Registry) (*geoIPResolver, error) {
	if cfg == nil || !cfg.Security.GeoIP.Enabled {
		return nil, nil
	}

	geoIP := cfg.Security.GeoIP
	resolver := &geoIPResolver{config: geoIP}
	if !config.GeoIPProviderUsesPlugin(geoIP.Provider) {
		return resolver, nil
	}

	providerName := geoIPProviderPluginName(geoIP)
	if providerName == "" {
		return nil, fmt.Errorf("geoip plugin is required")
	}

	pluginConfig := geoIPProviderPluginConfig(cfg, providerName, geoIP)
	provider, ownsProvider, err := loadGeoIPProviderPlugin(registry, providerName, pluginConfig)
	if err != nil {
		return nil, err
	}
	resolver.provider = provider
	resolver.providerName = providerName
	resolver.ownsProvider = ownsProvider
	return resolver, nil
}

func geoIPProviderPluginName(geoIP config.GeoIPConfig) string {
	name := strings.TrimSpace(geoIP.Plugin)
	if name != "" {
		return name
	}
	if config.GeoIPProviderUsesMaxMind(geoIP.Provider) {
		return defaultGeoIPProviderPlugin
	}
	return ""
}

func geoIPProviderPluginConfig(cfg *config.Config, providerName string, geoIP config.GeoIPConfig) map[string]interface{} {
	pluginConfig := make(map[string]interface{})
	if cfg != nil && cfg.Plugins != nil {
		for key, value := range cfg.Plugins[providerName] {
			pluginConfig[key] = value
		}
	}

	pluginConfig["enabled"] = true
	if path := strings.TrimSpace(geoIP.DatabasePath); path != "" {
		pluginConfig["databasePath"] = path
	}
	if path := strings.TrimSpace(geoIP.ASNDatabasePath); path != "" {
		pluginConfig["asnDatabasePath"] = path
	}
	return pluginConfig
}

func loadGeoIPProviderPlugin(registry *plugin.Registry, providerName string, pluginConfig map[string]interface{}) (coregeoip.Provider, bool, error) {
	registries := []*plugin.Registry{registry}
	if registry != plugin.DefaultRegistry {
		registries = append(registries, plugin.DefaultRegistry)
	}

	var lastErr error
	for _, candidate := range registries {
		if candidate == nil {
			continue
		}
		if p, created, err := candidate.NewPlugin(providerName, pluginConfig); created {
			if err != nil {
				return nil, false, fmt.Errorf("create geoip plugin %q: %w", providerName, err)
			}
			provider, err := geoIPProviderFromPlugin(providerName, p)
			if err != nil {
				return nil, false, err
			}
			return provider, true, nil
		}

		p, err := candidate.Get(providerName)
		if err != nil {
			lastErr = err
			continue
		}
		if err := p.Initialize(pluginConfig); err != nil {
			return nil, false, fmt.Errorf("initialize geoip plugin %q: %w", providerName, err)
		}
		provider, err := geoIPProviderFromPlugin(providerName, p)
		if err != nil {
			return nil, false, err
		}
		return provider, false, nil
	}

	if lastErr != nil {
		return nil, false, fmt.Errorf("load geoip plugin %q: %w", providerName, lastErr)
	}
	return nil, false, fmt.Errorf("load geoip plugin %q: plugin not found", providerName)
}

func geoIPProviderFromPlugin(providerName string, p plugin.Plugin) (coregeoip.Provider, error) {
	provider, ok := p.(coregeoip.Provider)
	if !ok {
		return nil, fmt.Errorf("geoip plugin %q does not implement geoip.Provider", providerName)
	}
	return provider, nil
}

func (resolver *geoIPResolver) Close() {
	if resolver == nil || resolver.provider == nil || !resolver.ownsProvider {
		return
	}
	_ = resolver.provider.Close()
	resolver.provider = nil
}

func (resolver *geoIPResolver) Resolve(r *http.Request, clientIP string) (GeoIPInfo, bool) {
	if resolver == nil || r == nil {
		return GeoIPInfo{}, false
	}

	provider := config.NormalizeGeoIPProvider(resolver.config.Provider)
	var info GeoIPInfo
	sources := make([]string, 0, 2)

	if config.GeoIPProviderUsesTrustedHeaders(provider) {
		if headerInfo, ok := resolver.resolveTrustedHeaders(r); ok {
			info.FillMissing(headerInfo)
			sources = appendGeoIPSource(sources, headerInfo.Source, config.GeoIPProviderTrustedHeaders)
		}
	}
	if resolver.provider != nil {
		if providerInfo, ok, err := resolver.provider.Lookup(r, clientIP); err == nil && ok {
			info.FillMissing(providerInfo)
			sources = appendGeoIPSource(sources, providerInfo.Source, resolver.providerName)
		}
	}
	if info.Empty() {
		return GeoIPInfo{}, false
	}
	info.Source = strings.Join(sources, "+")
	return info, true
}

func appendGeoIPSource(sources []string, source string, fallback string) []string {
	source = strings.TrimSpace(source)
	if source == "" {
		source = strings.TrimSpace(fallback)
	}
	if source == "" {
		return sources
	}
	for _, existing := range sources {
		if existing == source {
			return sources
		}
	}
	return append(sources, source)
}

func (resolver *geoIPResolver) resolveTrustedHeaders(r *http.Request) (GeoIPInfo, bool) {
	headers := config.EffectiveGeoIPTrustedHeaders(resolver.config.TrustedHeaders)
	info := GeoIPInfo{
		Country:      firstGeoIPHeader(r.Header, headers.Country),
		Region:       firstGeoIPHeader(r.Header, headers.Region),
		City:         firstGeoIPHeader(r.Header, headers.City),
		ASN:          firstGeoIPHeader(r.Header, headers.ASN),
		Organization: firstGeoIPHeader(r.Header, headers.Organization),
		Source:       config.GeoIPProviderTrustedHeaders,
	}
	return info, !info.Empty()
}

func firstGeoIPHeader(headers http.Header, candidates []string) string {
	for _, candidate := range candidates {
		value := strings.TrimSpace(headers.Get(candidate))
		if value == "" {
			continue
		}
		if beforeComma, _, ok := strings.Cut(value, ","); ok {
			value = strings.TrimSpace(beforeComma)
		}
		if value != "" {
			return value
		}
	}
	return ""
}

func (g *Gateway) replaceGeoIPResolver(next *geoIPResolver) {
	g.geoIPMu.Lock()
	old := g.geoIPResolver
	g.geoIPResolver = next
	g.geoIPMu.Unlock()
	if old != nil && !old.sharesProvider(next) {
		old.Close()
	}
}

func (resolver *geoIPResolver) sharesProvider(other *geoIPResolver) bool {
	return resolver != nil && other != nil && resolver.provider != nil && resolver.provider == other.provider
}

func (g *Gateway) resolveGeoIP(r *http.Request) (GeoIPInfo, bool) {
	g.geoIPMu.RLock()
	defer g.geoIPMu.RUnlock()
	if g.geoIPResolver == nil {
		return GeoIPInfo{}, false
	}
	return g.geoIPResolver.Resolve(r, GetClientIP(r))
}
