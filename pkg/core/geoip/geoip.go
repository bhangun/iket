package geoip

import (
	"net/http"
	"strings"
)

// Info is Iket's normalized request geolocation shape.
type Info struct {
	Country      string
	Region       string
	City         string
	ASN          string
	Organization string
	Source       string
}

func (info Info) Empty() bool {
	return strings.TrimSpace(info.Country) == "" &&
		strings.TrimSpace(info.Region) == "" &&
		strings.TrimSpace(info.City) == "" &&
		strings.TrimSpace(info.ASN) == "" &&
		strings.TrimSpace(info.Organization) == ""
}

func (info *Info) FillMissing(other Info) {
	if strings.TrimSpace(info.Country) == "" {
		info.Country = strings.TrimSpace(other.Country)
	}
	if strings.TrimSpace(info.Region) == "" {
		info.Region = strings.TrimSpace(other.Region)
	}
	if strings.TrimSpace(info.City) == "" {
		info.City = strings.TrimSpace(other.City)
	}
	if strings.TrimSpace(info.ASN) == "" {
		info.ASN = strings.TrimSpace(other.ASN)
	}
	if strings.TrimSpace(info.Organization) == "" {
		info.Organization = strings.TrimSpace(other.Organization)
	}
}

func (info Info) Value(field string) string {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "country":
		return info.Country
	case "region":
		return info.Region
	case "city":
		return info.City
	case "asn":
		return info.ASN
	case "organization", "org":
		return info.Organization
	case "source":
		return info.Source
	default:
		return ""
	}
}

// Provider is implemented by GeoIP lookup plugins.
type Provider interface {
	Lookup(r *http.Request, clientIP string) (Info, bool, error)
	Close() error
}
