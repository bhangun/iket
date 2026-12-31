package gateway

import (
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

type RouteAccessDecisionAudit struct {
	Outcome       string                             `json:"outcome,omitempty"`
	Reason        string                             `json:"reason,omitempty"`
	Authenticated bool                               `json:"authenticated"`
	Route         *RouteAccessDecisionRouteAudit     `json:"route,omitempty"`
	Controls      *RouteAccessDecisionControlsAudit  `json:"controls,omitempty"`
	Principal     *RouteAccessDecisionPrincipalAudit `json:"principal,omitempty"`
	Requirements  []string                           `json:"requirements,omitempty"`
	Notes         []string                           `json:"notes,omitempty"`
}

type RouteAccessDecisionRouteAudit struct {
	Path         string   `json:"path,omitempty"`
	Methods      []string `json:"methods,omitempty"`
	Name         string   `json:"name,omitempty"`
	Group        string   `json:"group,omitempty"`
	ServiceName  string   `json:"service_name,omitempty"`
	ServiceHost  string   `json:"service_host,omitempty"`
	ServiceGroup string   `json:"service_group,omitempty"`
}

type RouteAccessDecisionControlsAudit struct {
	AuthPlugin          string `json:"auth_plugin,omitempty"`
	StrategyName        string `json:"strategy_name,omitempty"`
	StrategyType        string `json:"strategy_type,omitempty"`
	AuthorizationPolicy string `json:"authorization_policy,omitempty"`
}

type RouteAccessDecisionPrincipalAudit struct {
	Source   string   `json:"source,omitempty"`
	Subject  string   `json:"subject,omitempty"`
	UserID   string   `json:"user_id,omitempty"`
	Username string   `json:"username,omitempty"`
	ClientID string   `json:"client_id,omitempty"`
	Issuer   string   `json:"issuer,omitempty"`
	Tenant   string   `json:"tenant,omitempty"`
	Roles    []string `json:"roles,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
}

func buildRouteAccessDecisionAudit(route config.RouterConfig, service *config.Service, principal *authcontext.Principal, authenticated bool, result RouteAccessExplanation, requirements, notes []string) *RouteAccessDecisionAudit {
	audit := &RouteAccessDecisionAudit{
		Outcome:       strings.TrimSpace(result.Outcome),
		Reason:        strings.TrimSpace(result.Reason),
		Authenticated: authenticated,
		Route:         buildRouteAccessDecisionRouteAudit(route, service),
		Controls:      buildRouteAccessDecisionControlsAudit(route, result),
		Principal:     buildRouteAccessDecisionPrincipalAudit(principal),
		Requirements:  cloneRouteAccessStrings(requirements),
		Notes:         cloneRouteAccessStrings(notes),
	}
	if audit.Outcome == "" {
		audit.Outcome = RouteAccessOutcomeAllowed
	}
	if audit.Reason == "" {
		audit.Reason = RouteAccessReasonPublicRoute
	}
	return audit
}

func buildRouteAccessDecisionRouteAudit(route config.RouterConfig, service *config.Service) *RouteAccessDecisionRouteAudit {
	audit := &RouteAccessDecisionRouteAudit{
		Path:        strings.TrimSpace(route.Path),
		Methods:     cloneRouteAccessStrings(route.EffectiveMethods()),
		Name:        strings.TrimSpace(route.Name),
		Group:       strings.TrimSpace(route.Group),
		ServiceName: strings.TrimSpace(route.ServiceName),
		ServiceHost: strings.TrimSpace(route.ServiceHost),
	}
	if service != nil {
		if audit.ServiceName == "" {
			audit.ServiceName = strings.TrimSpace(service.Name)
		}
		if audit.ServiceHost == "" {
			audit.ServiceHost = strings.TrimSpace(service.Host)
		}
		audit.ServiceGroup = strings.TrimSpace(service.Group)
	}
	if audit.Path == "" && len(audit.Methods) == 0 && audit.Name == "" && audit.Group == "" && audit.ServiceName == "" && audit.ServiceHost == "" && audit.ServiceGroup == "" {
		return nil
	}
	return audit
}

func buildRouteAccessDecisionControlsAudit(route config.RouterConfig, result RouteAccessExplanation) *RouteAccessDecisionControlsAudit {
	audit := &RouteAccessDecisionControlsAudit{
		AuthPlugin:          strings.TrimSpace(route.AuthPlugin),
		StrategyName:        strings.TrimSpace(route.AuthStrategy),
		StrategyType:        strings.TrimSpace(result.StrategyType),
		AuthorizationPolicy: strings.TrimSpace(route.AuthorizationPolicy),
	}
	if result.StrategyName != "" {
		audit.StrategyName = strings.TrimSpace(result.StrategyName)
	}
	if result.AuthorizationPolicy != "" {
		audit.AuthorizationPolicy = strings.TrimSpace(result.AuthorizationPolicy)
	}
	if audit.AuthPlugin == "" && audit.StrategyName == "" && audit.StrategyType == "" && audit.AuthorizationPolicy == "" {
		return nil
	}
	return audit
}

func buildRouteAccessDecisionPrincipalAudit(principal *authcontext.Principal) *RouteAccessDecisionPrincipalAudit {
	if principal == nil {
		return nil
	}
	audit := &RouteAccessDecisionPrincipalAudit{
		Source:   strings.TrimSpace(principal.Source),
		Subject:  strings.TrimSpace(principal.Subject),
		UserID:   strings.TrimSpace(principal.UserID),
		Username: strings.TrimSpace(principal.Username),
		ClientID: strings.TrimSpace(principal.ClientID),
		Issuer:   strings.TrimSpace(principal.Issuer),
		Tenant:   strings.TrimSpace(principal.Custom["tenant"]),
		Roles:    cloneRouteAccessStrings(principal.Roles),
		Groups:   cloneRouteAccessStrings(principal.Groups),
		Scopes:   cloneRouteAccessStrings(principal.Scopes),
	}
	if audit.Subject == "" {
		audit.Subject = audit.UserID
	}
	if audit.Source == "" && audit.Subject == "" && audit.UserID == "" && audit.Username == "" && audit.ClientID == "" && audit.Issuer == "" && audit.Tenant == "" && len(audit.Roles) == 0 && len(audit.Groups) == 0 && len(audit.Scopes) == 0 {
		return nil
	}
	return audit
}

func normalizeRouteAccessDecisionAudit(audit *RouteAccessDecisionAudit, outcome, reason string) *RouteAccessDecisionAudit {
	if audit == nil {
		return nil
	}
	normalized := *audit
	normalized.Outcome = strings.TrimSpace(normalized.Outcome)
	normalized.Reason = strings.TrimSpace(normalized.Reason)
	if normalized.Outcome == "" {
		normalized.Outcome = outcome
	}
	if normalized.Reason == "" {
		normalized.Reason = reason
	}
	normalized.Route = cloneRouteAccessDecisionRouteAudit(audit.Route)
	normalized.Controls = cloneRouteAccessDecisionControlsAudit(audit.Controls)
	normalized.Principal = cloneRouteAccessDecisionPrincipalAudit(audit.Principal)
	normalized.Requirements = cloneRouteAccessStrings(audit.Requirements)
	normalized.Notes = cloneRouteAccessStrings(audit.Notes)
	return &normalized
}

func cloneRouteAccessDecisionRouteAudit(audit *RouteAccessDecisionRouteAudit) *RouteAccessDecisionRouteAudit {
	if audit == nil {
		return nil
	}
	clone := *audit
	clone.Methods = cloneRouteAccessStrings(audit.Methods)
	return &clone
}

func cloneRouteAccessDecisionControlsAudit(audit *RouteAccessDecisionControlsAudit) *RouteAccessDecisionControlsAudit {
	if audit == nil {
		return nil
	}
	clone := *audit
	return &clone
}

func cloneRouteAccessDecisionPrincipalAudit(audit *RouteAccessDecisionPrincipalAudit) *RouteAccessDecisionPrincipalAudit {
	if audit == nil {
		return nil
	}
	clone := *audit
	clone.Roles = cloneRouteAccessStrings(audit.Roles)
	clone.Groups = cloneRouteAccessStrings(audit.Groups)
	clone.Scopes = cloneRouteAccessStrings(audit.Scopes)
	return &clone
}
