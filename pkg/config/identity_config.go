package config

type IdentityConfig struct {
	Providers map[string]IdentityProviderConfig `yaml:"providers,omitempty" json:"providers,omitempty"`
	ClaimMaps map[string]IdentityClaimMap       `yaml:"claim_maps,omitempty" json:"claim_maps,omitempty"`
}

type IdentityProviderConfig struct {
	Type               string   `yaml:"type,omitempty" json:"type,omitempty"`
	Issuer             string   `yaml:"issuer,omitempty" json:"issuer,omitempty"`
	JWKSURI            string   `yaml:"jwks_uri,omitempty" json:"jwks_uri,omitempty"`
	IntrospectionURI   string   `yaml:"introspection_uri,omitempty" json:"introspection_uri,omitempty"`
	ClientID           string   `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	ClientSecretRef    string   `yaml:"client_secret_ref,omitempty" json:"client_secret_ref,omitempty"`
	URL                string   `yaml:"url,omitempty" json:"url,omitempty"`
	BaseDN             string   `yaml:"base_dn,omitempty" json:"base_dn,omitempty"`
	BindDN             string   `yaml:"bind_dn,omitempty" json:"bind_dn,omitempty"`
	BindPasswordRef    string   `yaml:"bind_password_ref,omitempty" json:"bind_password_ref,omitempty"`
	UserFilter         string   `yaml:"user_filter,omitempty" json:"user_filter,omitempty"`
	UserDNTemplate     string   `yaml:"user_dn_template,omitempty" json:"user_dn_template,omitempty"`
	GroupBaseDN        string   `yaml:"group_base_dn,omitempty" json:"group_base_dn,omitempty"`
	GroupFilter        string   `yaml:"group_filter,omitempty" json:"group_filter,omitempty"`
	StartTLS           bool     `yaml:"start_tls,omitempty" json:"start_tls,omitempty"`
	InsecureSkipVerify bool     `yaml:"insecure_skip_verify,omitempty" json:"insecure_skip_verify,omitempty"`
	CACertFile         string   `yaml:"ca_cert_file,omitempty" json:"ca_cert_file,omitempty"`
	SubjectAttribute   string   `yaml:"subject_attribute,omitempty" json:"subject_attribute,omitempty"`
	UsernameAttribute  string   `yaml:"username_attribute,omitempty" json:"username_attribute,omitempty"`
	EmailAttribute     string   `yaml:"email_attribute,omitempty" json:"email_attribute,omitempty"`
	GroupsAttribute    string   `yaml:"groups_attribute,omitempty" json:"groups_attribute,omitempty"`
	RolesAttribute     string   `yaml:"roles_attribute,omitempty" json:"roles_attribute,omitempty"`
	GroupNameAttribute string   `yaml:"group_name_attribute,omitempty" json:"group_name_attribute,omitempty"`
	Attributes         []string `yaml:"attributes,omitempty" json:"attributes,omitempty"`
}

type IdentityClaimMap struct {
	Subject  string              `yaml:"subject,omitempty" json:"subject,omitempty"`
	ClientID string              `yaml:"client_id,omitempty" json:"client_id,omitempty"`
	Tenant   []string            `yaml:"tenant,omitempty" json:"tenant,omitempty"`
	Scopes   []string            `yaml:"scopes,omitempty" json:"scopes,omitempty"`
	Roles    []string            `yaml:"roles,omitempty" json:"roles,omitempty"`
	Groups   []string            `yaml:"groups,omitempty" json:"groups,omitempty"`
	Custom   map[string][]string `yaml:"custom,omitempty" json:"custom,omitempty"`
}

type AuthConfig struct {
	Strategies map[string]AuthStrategyConfig `yaml:"strategies,omitempty" json:"strategies,omitempty"`
}

type AuthStrategyConfig struct {
	Type              string   `yaml:"type,omitempty" json:"type,omitempty"`
	Provider          string   `yaml:"provider,omitempty" json:"provider,omitempty"`
	ClaimMap          string   `yaml:"claim_map,omitempty" json:"claim_map,omitempty"`
	AllowedAudiences  []string `yaml:"allowed_audiences,omitempty" json:"allowed_audiences,omitempty"`
	AllowedAlgorithms []string `yaml:"allowed_algorithms,omitempty" json:"allowed_algorithms,omitempty"`
	CacheTTL          string   `yaml:"cache_ttl,omitempty" json:"cache_ttl,omitempty"`
	Header            string   `yaml:"header,omitempty" json:"header,omitempty"`
}

type AuthorizationConfig struct {
	Policies map[string]AuthorizationPolicyConfig `yaml:"policies,omitempty" json:"policies,omitempty"`
}

type AuthorizationPolicyConfig struct {
	AllOf       []AuthorizationCondition `yaml:"all_of,omitempty" json:"all_of,omitempty"`
	AnyOf       []AuthorizationCondition `yaml:"any_of,omitempty" json:"any_of,omitempty"`
	Not         *AuthorizationCondition  `yaml:"not,omitempty" json:"not,omitempty"`
	ScopesAny   []string                 `yaml:"scopes_any,omitempty" json:"scopes_any,omitempty"`
	ScopesAll   []string                 `yaml:"scopes_all,omitempty" json:"scopes_all,omitempty"`
	RolesAny    []string                 `yaml:"roles_any,omitempty" json:"roles_any,omitempty"`
	RolesAll    []string                 `yaml:"roles_all,omitempty" json:"roles_all,omitempty"`
	GroupsAny   []string                 `yaml:"groups_any,omitempty" json:"groups_any,omitempty"`
	ClientIDs   []string                 `yaml:"client_ids,omitempty" json:"client_ids,omitempty"`
	Tenants     []string                 `yaml:"tenants,omitempty" json:"tenants,omitempty"`
	ClaimsMatch map[string]string        `yaml:"claims_match,omitempty" json:"claims_match,omitempty"`
}

type AuthorizationCondition = AuthorizationPolicyConfig
