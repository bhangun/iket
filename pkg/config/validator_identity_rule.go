package config

type IdentityConfigRule struct{}

func (r *IdentityConfigRule) Validate(cfg *Config) error {
	return validateIdentityConfig(cfg)
}
