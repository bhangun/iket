package gateway

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	ldap "github.com/go-ldap/ldap/v3"
)

const defaultLDAPTimeout = 5 * time.Second

func (g *Gateway) authenticateRouteLDAPBind(r *http.Request, strategy config.AuthStrategyConfig) (authcontext.Principal, bool) {
	providerName := strings.TrimSpace(strategy.Provider)
	if providerName == "" {
		return authcontext.Principal{}, false
	}
	provider, ok := g.config.Identity.Providers[providerName]
	if !ok || strings.TrimSpace(provider.Type) != config.IdentityProviderTypeLDAP {
		return authcontext.Principal{}, false
	}

	username, password, ok := r.BasicAuth()
	if !ok || strings.TrimSpace(username) == "" || password == "" {
		return authcontext.Principal{}, false
	}
	principal, err := AuthenticateLDAPCredentials(providerName, provider, username, password)
	if err != nil {
		return authcontext.Principal{}, false
	}
	return principal, true
}

// AuthenticateLDAPCredentials verifies username/password credentials against an LDAP provider and returns a normalized principal.
func AuthenticateLDAPCredentials(providerName string, provider config.IdentityProviderConfig, username, password string) (authcontext.Principal, error) {
	conn, err := dialLDAPProvider(provider)
	if err != nil {
		return authcontext.Principal{}, err
	}
	defer conn.Close()

	serviceBound, err := bindLDAPServiceAccount(conn, provider)
	if err != nil {
		return authcontext.Principal{}, err
	}

	userDN, entry, err := resolveLDAPUser(conn, provider, username)
	if err != nil {
		return authcontext.Principal{}, err
	}
	if strings.TrimSpace(userDN) == "" {
		return authcontext.Principal{}, errors.New("ldap user DN was empty")
	}

	groups, err := ldapGroupsForUser(conn, provider, username, userDN, entry, serviceBound)
	if err != nil {
		return authcontext.Principal{}, err
	}
	if err := conn.Bind(userDN, password); err != nil {
		return authcontext.Principal{}, err
	}
	if !serviceBound {
		userGroups, err := ldapSearchGroupsForUser(conn, provider, username, userDN)
		if err != nil {
			return authcontext.Principal{}, err
		}
		groups = appendUniqueFoldedStrings(groups, userGroups...)
	}

	return ldapPrincipalFromEntry(providerName, provider, username, userDN, entry, groups), nil
}

func dialLDAPProvider(provider config.IdentityProviderConfig) (*ldap.Conn, error) {
	ldapURL := strings.TrimSpace(provider.URL)
	if ldapURL == "" {
		return nil, errors.New("ldap provider url is required")
	}
	tlsConfig, err := ldapTLSConfig(provider)
	if err != nil {
		return nil, err
	}
	opts := []ldap.DialOpt{ldap.DialWithDialer(&net.Dialer{Timeout: defaultLDAPTimeout})}
	if tlsConfig != nil {
		opts = append(opts, ldap.DialWithTLSConfig(tlsConfig))
	}
	conn, err := ldap.DialURL(ldapURL, opts...)
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(defaultLDAPTimeout)
	if provider.StartTLS {
		if err := conn.StartTLS(tlsConfig); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func ldapTLSConfig(provider config.IdentityProviderConfig) (*tls.Config, error) {
	ldapURL, err := url.Parse(strings.TrimSpace(provider.URL))
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         strings.TrimSpace(ldapURL.Hostname()),
		InsecureSkipVerify: provider.InsecureSkipVerify,
	}
	if caCertFile := strings.TrimSpace(provider.CACertFile); caCertFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		pem, err := os.ReadFile(caCertFile)
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("failed to parse ldap ca cert file %s", caCertFile)
		}
		tlsConfig.RootCAs = roots
	}
	if !provider.StartTLS && !strings.EqualFold(ldapURL.Scheme, "ldaps") && !provider.InsecureSkipVerify && strings.TrimSpace(provider.CACertFile) == "" {
		return nil, nil
	}
	return tlsConfig, nil
}

func bindLDAPServiceAccount(conn *ldap.Conn, provider config.IdentityProviderConfig) (bool, error) {
	bindDN := strings.TrimSpace(provider.BindDN)
	passwordRef := strings.TrimSpace(provider.BindPasswordRef)
	if bindDN == "" && passwordRef == "" {
		return false, nil
	}
	password, err := config.ResolveSecretRef(passwordRef)
	if err != nil {
		return false, err
	}
	if bindDN == "" || password == "" {
		return false, errors.New("ldap bind_dn and bind_password_ref are both required for service bind")
	}
	if err := conn.Bind(bindDN, password); err != nil {
		return false, err
	}
	return true, nil
}

func resolveLDAPUser(conn *ldap.Conn, provider config.IdentityProviderConfig, username string) (string, *ldap.Entry, error) {
	filter := strings.TrimSpace(provider.UserFilter)
	if filter != "" {
		result, err := conn.Search(ldap.NewSearchRequest(
			strings.TrimSpace(provider.BaseDN),
			ldap.ScopeWholeSubtree,
			ldap.NeverDerefAliases,
			2,
			int(defaultLDAPTimeout/time.Second),
			false,
			renderLDAPFilterTemplate(filter, username, ""),
			ldapUserSearchAttributes(provider),
			nil,
		))
		if err != nil {
			return "", nil, err
		}
		if len(result.Entries) != 1 {
			return "", nil, fmt.Errorf("ldap user search returned %d entries", len(result.Entries))
		}
		return result.Entries[0].DN, result.Entries[0], nil
	}
	if template := strings.TrimSpace(provider.UserDNTemplate); template != "" {
		return renderLDAPDNTemplate(template, username), nil, nil
	}
	return "", nil, errors.New("ldap user_filter or user_dn_template is required")
}

func ldapGroupsForUser(conn *ldap.Conn, provider config.IdentityProviderConfig, username, userDN string, entry *ldap.Entry, serviceBound bool) ([]string, error) {
	groups := normalizeLDAPGroupValues(ldapEntryValues(entry, ldapProviderAttr(provider.GroupsAttribute, "memberOf")))
	if serviceBound {
		searchedGroups, err := ldapSearchGroupsForUser(conn, provider, username, userDN)
		if err != nil {
			return nil, err
		}
		groups = appendUniqueFoldedStrings(groups, searchedGroups...)
	}
	return groups, nil
}

func ldapSearchGroupsForUser(conn *ldap.Conn, provider config.IdentityProviderConfig, username, userDN string) ([]string, error) {
	groupFilter := strings.TrimSpace(provider.GroupFilter)
	if groupFilter == "" {
		return nil, nil
	}
	groupBaseDN := strings.TrimSpace(provider.GroupBaseDN)
	if groupBaseDN == "" {
		groupBaseDN = strings.TrimSpace(provider.BaseDN)
	}
	result, err := conn.Search(ldap.NewSearchRequest(
		groupBaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		int(defaultLDAPTimeout/time.Second),
		false,
		renderLDAPFilterTemplate(groupFilter, username, userDN),
		[]string{ldapProviderAttr(provider.GroupNameAttribute, "cn")},
		nil,
	))
	if err != nil {
		return nil, err
	}
	groupNameAttr := ldapProviderAttr(provider.GroupNameAttribute, "cn")
	groups := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		name := strings.TrimSpace(entry.GetAttributeValue(groupNameAttr))
		if name == "" {
			name = ldapGroupLabelFromDN(entry.DN)
		}
		if name != "" {
			groups = append(groups, name)
		}
	}
	return groups, nil
}

func ldapPrincipalFromEntry(providerName string, provider config.IdentityProviderConfig, inputUsername, userDN string, entry *ldap.Entry, groups []string) authcontext.Principal {
	subject := firstNonEmpty(
		ldapEntryValue(entry, ldapProviderAttr(provider.SubjectAttribute, "uid")),
		ldapEntryValue(entry, ldapProviderAttr(provider.UsernameAttribute, "uid")),
		inputUsername,
		userDN,
	)
	username := firstNonEmpty(
		ldapEntryValue(entry, ldapProviderAttr(provider.UsernameAttribute, "uid")),
		inputUsername,
	)
	email := ldapEntryValue(entry, ldapProviderAttr(provider.EmailAttribute, "mail"))
	roles := normalizeLDAPGroupValues(ldapEntryValues(entry, strings.TrimSpace(provider.RolesAttribute)))
	groups = appendUniqueFoldedStrings(groups, normalizeLDAPGroupValues(ldapEntryValues(entry, ldapProviderAttr(provider.GroupsAttribute, "memberOf")))...)

	custom := map[string]string{
		"provider": providerName,
		"ldap_dn":  userDN,
	}
	if email != "" {
		custom["email"] = email
	}
	if username != "" {
		custom["username"] = username
	}
	for _, attr := range provider.Attributes {
		attr = strings.TrimSpace(attr)
		if attr == "" {
			continue
		}
		if value := ldapEntryValue(entry, attr); value != "" {
			custom[attr] = value
		}
	}

	return authcontext.Principal{
		Source:   principalSourceLDAP,
		Subject:  subject,
		UserID:   subject,
		Username: username,
		Email:    email,
		Roles:    roles,
		Groups:   groups,
		Issuer:   strings.TrimSpace(provider.URL),
		Custom:   custom,
	}
}

func renderLDAPFilterTemplate(template, username, userDN string) string {
	rendered := strings.ReplaceAll(template, "{{username}}", ldap.EscapeFilter(username))
	rendered = strings.ReplaceAll(rendered, "{{dn}}", ldap.EscapeFilter(userDN))
	return rendered
}

func renderLDAPDNTemplate(template, username string) string {
	return strings.ReplaceAll(template, "{{username}}", ldap.EscapeDN(username))
}

func ldapUserSearchAttributes(provider config.IdentityProviderConfig) []string {
	attributes := map[string]struct{}{}
	for _, attr := range []string{
		ldapProviderAttr(provider.SubjectAttribute, "uid"),
		ldapProviderAttr(provider.UsernameAttribute, "uid"),
		ldapProviderAttr(provider.EmailAttribute, "mail"),
		ldapProviderAttr(provider.GroupsAttribute, "memberOf"),
		strings.TrimSpace(provider.RolesAttribute),
	} {
		if attr != "" {
			attributes[attr] = struct{}{}
		}
	}
	for _, attr := range provider.Attributes {
		if trimmed := strings.TrimSpace(attr); trimmed != "" {
			attributes[trimmed] = struct{}{}
		}
	}
	out := make([]string, 0, len(attributes))
	for attr := range attributes {
		out = append(out, attr)
	}
	sort.Strings(out)
	return out
}

func ldapProviderAttr(value, fallback string) string {
	if trimmed := strings.TrimSpace(value); trimmed != "" {
		return trimmed
	}
	return fallback
}

func ldapEntryValue(entry *ldap.Entry, attr string) string {
	if entry == nil || strings.TrimSpace(attr) == "" {
		return ""
	}
	return strings.TrimSpace(entry.GetAttributeValue(attr))
}

func ldapEntryValues(entry *ldap.Entry, attr string) []string {
	if entry == nil || strings.TrimSpace(attr) == "" {
		return nil
	}
	values := entry.GetAttributeValues(attr)
	out := make([]string, 0, len(values))
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func normalizeLDAPGroupValues(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if label := ldapGroupLabelFromDN(value); label != "" {
			out = appendUniqueFoldedStrings(out, label)
		}
	}
	return out
}

func ldapGroupLabelFromDN(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	dn, err := ldap.ParseDN(value)
	if err != nil || len(dn.RDNs) == 0 || len(dn.RDNs[0].Attributes) == 0 {
		return value
	}
	return strings.TrimSpace(dn.RDNs[0].Attributes[0].Value)
}

func appendUniqueFoldedStrings(values []string, candidates ...string) []string {
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || containsFolded(values, candidate) {
			continue
		}
		values = append(values, candidate)
	}
	return values
}
