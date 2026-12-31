package config

// Config represents the main configuration structure
type Config struct {
	Server                    ServerConfig                        `yaml:"server"`
	Security                  SecurityConfig                      `yaml:"security"`
	Storage                   StorageConfig                       `yaml:"storage,omitempty"`
	Identity                  IdentityConfig                      `yaml:"identity,omitempty" json:"identity,omitempty"`
	Auth                      AuthConfig                          `yaml:"auth,omitempty" json:"auth,omitempty"`
	Authorization             AuthorizationConfig                 `yaml:"authorization,omitempty" json:"authorization,omitempty"`
	IdentityProjectionPresets map[string]IdentityProjectionConfig `yaml:"identityProjectionPresets,omitempty" json:"identity_projection_presets,omitempty"`
	AIPolicyPresets           map[string]AIPolicyPreset           `yaml:"aiPolicyPresets,omitempty" json:"ai_policy_presets,omitempty"`
	Services                  []ServiceConfig                     `yaml:"services,omitempty"` // New service-based configuration
	Plugins                   map[string]map[string]interface{}   `yaml:"plugins"`
}
