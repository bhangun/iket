package config

func BuiltinIdentityProjectionPresets() map[string]IdentityProjectionPreset {
	return map[string]IdentityProjectionPreset{
		"minimal_user": {
			SubjectHeader:  "X-Iket-Subject",
			ClientIDHeader: "X-Iket-Client-ID",
		},
		"service_identity": {
			SubjectHeader:    "X-Iket-Subject",
			ClientIDHeader:   "X-Iket-Client-ID",
			ProviderHeader:   "X-Iket-Provider",
			AuthMethodHeader: "X-Iket-Auth-Method",
		},
		"tenant_only": {
			TenantHeader: "X-Iket-Tenant",
		},
	}
}
