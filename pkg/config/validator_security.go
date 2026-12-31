package config

// SecurityConfigRule validates security configuration
type SecurityConfigRule struct{}

func (r *SecurityConfigRule) Validate(cfg *Config) error {
	if err := validateTrustedProxyCIDRs(cfg.Security.TrustedProxyCIDRs); err != nil { return err }
	if err := validateSecurityAuthentication(cfg); err != nil {
		return err
	}
	if err := validateSecurityMutationPolicy(cfg); err != nil {
		return err
	}
	if err := validateSecurityLimitProfiles(cfg); err != nil {
		return err
	}
	if err := validateSecurityDigestProfiles(cfg); err != nil {
		return err
	}
	if err := validateSecurityNotifications(cfg); err != nil {
		return err
	}
	return nil
}
