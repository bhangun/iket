package geoipmmdb

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	coregeoip "github.com/bhangun/iket/pkg/core/geoip"
	"github.com/bhangun/iket/pkg/plugin"
	"github.com/oschwald/maxminddb-golang"
)

const pluginName = "geoip_mmdb"

// Plugin resolves GeoIP fields from MaxMind/GeoLite2/DB-IP compatible MMDB files.
type Plugin struct {
	mu              sync.RWMutex
	enabled         bool
	databasePath    string
	asnDatabasePath string
	database        *maxminddb.Reader
	asnDatabase     *maxminddb.Reader
}

func New() *Plugin {
	return &Plugin{}
}

func (p *Plugin) Name() string {
	return pluginName
}

func (p *Plugin) Initialize(config map[string]interface{}) error {
	if len(config) == 0 {
		return nil
	}

	databasePath := stringSetting(config, "databasePath", "database_path", "cityDatabasePath", "city_database_path")
	asnDatabasePath := stringSetting(config, "asnDatabasePath", "asn_database_path")
	enabled, hasEnabled := boolSetting(config, "enabled")
	if hasEnabled && !enabled {
		p.swap(false, "", "", nil, nil)
		return nil
	}
	if !hasEnabled && databasePath == "" && asnDatabasePath == "" {
		return nil
	}
	if databasePath == "" && asnDatabasePath == "" {
		return fmt.Errorf("databasePath or asnDatabasePath is required")
	}

	var database *maxminddb.Reader
	var asnDatabase *maxminddb.Reader
	if databasePath != "" {
		db, err := maxminddb.Open(databasePath)
		if err != nil {
			return fmt.Errorf("open databasePath: %w", err)
		}
		database = db
	}
	if asnDatabasePath != "" {
		db, err := maxminddb.Open(asnDatabasePath)
		if err != nil {
			closeReader(database)
			return fmt.Errorf("open asnDatabasePath: %w", err)
		}
		asnDatabase = db
	}

	p.swap(true, databasePath, asnDatabasePath, database, asnDatabase)
	return nil
}

func (p *Plugin) Lookup(_ *http.Request, clientIP string) (coregeoip.Info, bool, error) {
	ip := net.ParseIP(strings.TrimSpace(clientIP))
	if ip == nil {
		return coregeoip.Info{}, false, nil
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.enabled {
		return coregeoip.Info{}, false, nil
	}

	var info coregeoip.Info
	if p.database != nil {
		if dbInfo, ok := lookupMMDBGeoIP(p.database, ip); ok {
			info.FillMissing(dbInfo)
		}
	}
	if p.asnDatabase != nil {
		if asnInfo, ok := lookupMMDBGeoIP(p.asnDatabase, ip); ok {
			info.FillMissing(asnInfo)
		}
	}
	if info.Empty() {
		return coregeoip.Info{}, false, nil
	}
	info.Source = "maxmind"
	return info, true, nil
}

func (p *Plugin) Close() error {
	p.swap(false, "", "", nil, nil)
	return nil
}

func (p *Plugin) Health() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if !p.enabled {
		return nil
	}
	if p.database == nil && p.asnDatabase == nil {
		return fmt.Errorf("geoip mmdb plugin enabled without a database")
	}
	return nil
}

func (p *Plugin) Status() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.enabled {
		return "enabled"
	}
	return "disabled"
}

func (p *Plugin) Diagnostics() map[string]interface{} {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]interface{}{
		"enabled":         p.enabled,
		"databasePath":    p.databasePath,
		"asnDatabasePath": p.asnDatabasePath,
	}
}

func (p *Plugin) swap(enabled bool, databasePath, asnDatabasePath string, database, asnDatabase *maxminddb.Reader) {
	p.mu.Lock()
	oldDatabase := p.database
	oldASNDatabase := p.asnDatabase
	p.enabled = enabled
	p.databasePath = databasePath
	p.asnDatabasePath = asnDatabasePath
	p.database = database
	p.asnDatabase = asnDatabase
	p.mu.Unlock()

	closeReader(oldDatabase)
	closeReader(oldASNDatabase)
}

func closeReader(reader *maxminddb.Reader) {
	if reader != nil {
		_ = reader.Close()
	}
}

func stringSetting(config map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		value, ok := config[key]
		if !ok {
			continue
		}
		if text, ok := value.(string); ok {
			if text = strings.TrimSpace(text); text != "" {
				return text
			}
		}
	}
	return ""
}

func boolSetting(config map[string]interface{}, key string) (bool, bool) {
	value, ok := config[key]
	if !ok {
		return false, false
	}
	switch typed := value.(type) {
	case bool:
		return typed, true
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "true", "1", "yes", "on":
			return true, true
		case "false", "0", "no", "off":
			return false, true
		}
	}
	return false, true
}

type mmdbGeoRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
	RegisteredCountry struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"registered_country"`
	Subdivisions []struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"subdivisions"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Traits struct {
		AutonomousSystemNumber       uint   `maxminddb:"autonomous_system_number"`
		AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
	} `maxminddb:"traits"`
	AutonomousSystemNumber       uint   `maxminddb:"autonomous_system_number"`
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
}

func lookupMMDBGeoIP(reader *maxminddb.Reader, ip net.IP) (coregeoip.Info, bool) {
	var record mmdbGeoRecord
	if err := reader.Lookup(ip, &record); err != nil {
		return coregeoip.Info{}, false
	}

	country := strings.TrimSpace(record.Country.ISOCode)
	if country == "" {
		country = strings.TrimSpace(record.RegisteredCountry.ISOCode)
	}
	region := ""
	if len(record.Subdivisions) > 0 {
		region = strings.TrimSpace(record.Subdivisions[0].ISOCode)
	}
	city := strings.TrimSpace(record.City.Names["en"])
	asn := record.AutonomousSystemNumber
	if asn == 0 {
		asn = record.Traits.AutonomousSystemNumber
	}
	organization := strings.TrimSpace(record.AutonomousSystemOrganization)
	if organization == "" {
		organization = strings.TrimSpace(record.Traits.AutonomousSystemOrganization)
	}

	info := coregeoip.Info{
		Country:      country,
		Region:       region,
		City:         city,
		Organization: organization,
		Source:       "maxmind",
	}
	if asn > 0 {
		info.ASN = strconv.FormatUint(uint64(asn), 10)
	}
	return info, !info.Empty()
}

func init() {
	plugin.RegisterFactory(pluginName, newPluginFromConfig)
	plugin.RegisterFactory("geoip-mmdb", newPluginFromConfig)
	plugin.RegisterFactory("maxmind_geoip", newPluginFromConfig)
}

func newPluginFromConfig(config map[string]interface{}) (plugin.Plugin, error) {
	p := New()
	if err := p.Initialize(config); err != nil {
		return nil, err
	}
	return p, nil
}
