package gateway

import (
	"sort"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/config"
)

type policyHitRuntimeState struct {
	Total             int
	ByReason          map[string]int
	ByReasonFirstSeen map[string]time.Time
	ByReasonLastSeen  map[string]time.Time
	ByRoute           map[string]policyHitRouteRuntimeState
	Events            []policyHitEvent
	UpdatedAt         time.Time
}

type policyHitRouteRuntimeState struct {
	ServiceName       string
	RoutePath         string
	Total             int
	ByReason          map[string]int
	ByReasonFirstSeen map[string]time.Time
	ByReasonLastSeen  map[string]time.Time
	FirstSeenAt       time.Time
	LastSeenAt        time.Time
}

type policyHitEvent struct {
	ServiceName string
	RoutePath   string
	Reason      string
	OccurredAt  time.Time
}

type PolicyHitReasonSummary struct {
	Reason      string    `json:"reason"`
	Count       int       `json:"count"`
	Audit       bool      `json:"audit,omitempty"`
	FirstSeenAt time.Time `json:"first_seen_at,omitempty"`
	LastSeenAt  time.Time `json:"last_seen_at,omitempty"`
}

type PolicyHitRouteSummary struct {
	ServiceName   string         `json:"service_name,omitempty"`
	RoutePath     string         `json:"route_path"`
	Total         int            `json:"total"`
	EnforcedTotal int            `json:"enforced_total"`
	AuditTotal    int            `json:"audit_total"`
	ByReason      map[string]int `json:"by_reason,omitempty"`
	FirstSeenAt   time.Time      `json:"first_seen_at,omitempty"`
	LastSeenAt    time.Time      `json:"last_seen_at,omitempty"`
}

type PolicyHitSummary struct {
	Total         int                      `json:"total"`
	EnforcedTotal int                      `json:"enforced_total"`
	AuditTotal    int                      `json:"audit_total"`
	Reasons       []PolicyHitReasonSummary `json:"reasons,omitempty"`
	Routes        []PolicyHitRouteSummary  `json:"routes,omitempty"`
	UpdatedAt     time.Time                `json:"updated_at,omitempty"`
}

type PolicyHitWindowSummary struct {
	Window         string                   `json:"window"`
	WindowSeconds  int64                    `json:"window_seconds"`
	Total          int                      `json:"total"`
	EnforcedTotal  int                      `json:"enforced_total"`
	AuditTotal     int                      `json:"audit_total"`
	Reasons        []PolicyHitReasonSummary `json:"reasons,omitempty"`
	Routes         []PolicyHitRouteSummary  `json:"routes,omitempty"`
	Since          time.Time                `json:"since,omitempty"`
	TopReason      string                   `json:"top_reason,omitempty"`
	TopRoutePath   string                   `json:"top_route_path,omitempty"`
	TopServiceName string                   `json:"top_service_name,omitempty"`
}

const (
	PolicyHitModeAll      = "all"
	PolicyHitModeEnforced = "enforced"
	PolicyHitModeAudit    = "audit"
)

type PolicyHitOptions struct {
	Mode        string
	ServiceName string
	RoutePath   string
	Reason      string
	MinCount    int
}

type PolicyAlert struct {
	Severity    string    `json:"severity"`
	ServiceName string    `json:"service_name,omitempty"`
	RoutePath   string    `json:"route_path"`
	Reason      string    `json:"reason"`
	Count       int       `json:"count"`
	Since       time.Time `json:"since,omitempty"`
}

type PolicyAlertSummary struct {
	Window        string         `json:"window"`
	WindowSeconds int64          `json:"window_seconds"`
	MinCount      int            `json:"min_count"`
	TotalAlerts   int            `json:"total_alerts"`
	BySeverity    map[string]int `json:"by_severity,omitempty"`
	Alerts        []PolicyAlert  `json:"alerts,omitempty"`
}

type PolicyAlertOptions struct {
	IncludeAudit bool
}

func (g *Gateway) RecordPolicyHit(route config.RouterConfig, reason string) {
	g.recordPolicyHitAt(route, reason, time.Now().UTC())
}

func (g *Gateway) recordPolicyHitAt(route config.RouterConfig, reason string, occurredAt time.Time) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return
	}
	serviceName := strings.TrimSpace(route.ServiceName)
	routePath := strings.TrimSpace(route.Path)
	if routePath == "" {
		routePath = "/"
	}
	routeKey := serviceName + "|" + routePath

	g.policyStateMu.Lock()
	defer g.policyStateMu.Unlock()

	if g.policyState.ByReason == nil {
		g.policyState.ByReason = make(map[string]int)
	}
	if g.policyState.ByReasonFirstSeen == nil {
		g.policyState.ByReasonFirstSeen = make(map[string]time.Time)
	}
	if g.policyState.ByReasonLastSeen == nil {
		g.policyState.ByReasonLastSeen = make(map[string]time.Time)
	}
	if g.policyState.ByRoute == nil {
		g.policyState.ByRoute = make(map[string]policyHitRouteRuntimeState)
	}
	g.policyState.Total++
	g.policyState.ByReason[reason]++
	g.policyState.ByReasonFirstSeen[reason] = earliestPolicyHitTime(g.policyState.ByReasonFirstSeen[reason], occurredAt)
	g.policyState.ByReasonLastSeen[reason] = latestPolicyHitTime(g.policyState.ByReasonLastSeen[reason], occurredAt)
	entry := g.policyState.ByRoute[routeKey]
	if entry.ByReason == nil {
		entry.ByReason = make(map[string]int)
	}
	if entry.ByReasonFirstSeen == nil {
		entry.ByReasonFirstSeen = make(map[string]time.Time)
	}
	if entry.ByReasonLastSeen == nil {
		entry.ByReasonLastSeen = make(map[string]time.Time)
	}
	entry.ServiceName = serviceName
	entry.RoutePath = routePath
	entry.Total++
	entry.ByReason[reason]++
	entry.ByReasonFirstSeen[reason] = earliestPolicyHitTime(entry.ByReasonFirstSeen[reason], occurredAt)
	entry.ByReasonLastSeen[reason] = latestPolicyHitTime(entry.ByReasonLastSeen[reason], occurredAt)
	entry.FirstSeenAt = earliestPolicyHitTime(entry.FirstSeenAt, occurredAt)
	entry.LastSeenAt = latestPolicyHitTime(entry.LastSeenAt, occurredAt)
	g.policyState.ByRoute[routeKey] = entry
	g.policyState.Events = append(g.policyState.Events, policyHitEvent{
		ServiceName: serviceName,
		RoutePath:   routePath,
		Reason:      reason,
		OccurredAt:  occurredAt,
	})
	g.trimPolicyHitEventsLocked(occurredAt)
	g.policyState.UpdatedAt = occurredAt
}

func (g *Gateway) PolicyHitSummary() PolicyHitSummary {
	return g.PolicyHitSummaryWithOptions(PolicyHitOptions{})
}

func (g *Gateway) PolicyHitSummaryWithOptions(options PolicyHitOptions) PolicyHitSummary {
	g.policyStateMu.RLock()
	defer g.policyStateMu.RUnlock()

	mode := NormalizePolicyHitMode(options.Mode)
	serviceNameFilter := strings.TrimSpace(options.ServiceName)
	routePathFilter := strings.TrimSpace(options.RoutePath)
	reasonFilter := strings.TrimSpace(options.Reason)
	minCount := normalizePolicyHitMinCount(options.MinCount)
	summary := PolicyHitSummary{
		UpdatedAt: g.policyState.UpdatedAt,
	}
	reasons := make(map[string]int)
	reasonFirstSeen := make(map[string]time.Time)
	reasonLastSeen := make(map[string]time.Time)
	for _, entry := range g.policyState.ByRoute {
		if !policyHitRouteMatchesFilters(entry, serviceNameFilter, routePathFilter) {
			continue
		}
		copyReasons := make(map[string]int, len(entry.ByReason))
		routeTotal := 0
		routeEnforcedTotal := 0
		routeAuditTotal := 0
		var routeFirstSeen time.Time
		var routeLastSeen time.Time
		for reason, count := range entry.ByReason {
			if !policyHitReasonMatchesFilters(reason, mode, reasonFilter) {
				continue
			}
			copyReasons[reason] = count
			reasons[reason] += count
			firstSeen := entry.ByReasonFirstSeen[reason]
			lastSeen := entry.ByReasonLastSeen[reason]
			reasonFirstSeen[reason] = earliestPolicyHitTime(reasonFirstSeen[reason], firstSeen)
			reasonLastSeen[reason] = latestPolicyHitTime(reasonLastSeen[reason], lastSeen)
			routeFirstSeen = earliestPolicyHitTime(routeFirstSeen, firstSeen)
			routeLastSeen = latestPolicyHitTime(routeLastSeen, lastSeen)
			routeTotal += count
			if isAuditPolicyHitReason(reason) {
				routeAuditTotal += count
			} else {
				routeEnforcedTotal += count
			}
		}
		if routeTotal == 0 {
			continue
		}
		if routeTotal >= minCount {
			summary.Routes = append(summary.Routes, PolicyHitRouteSummary{
				ServiceName:   entry.ServiceName,
				RoutePath:     entry.RoutePath,
				Total:         routeTotal,
				EnforcedTotal: routeEnforcedTotal,
				AuditTotal:    routeAuditTotal,
				ByReason:      copyReasons,
				FirstSeenAt:   routeFirstSeen,
				LastSeenAt:    routeLastSeen,
			})
		}
	}
	for reason, count := range reasons {
		audit := isAuditPolicyHitReason(reason)
		summary.Total += count
		if audit {
			summary.AuditTotal += count
		} else {
			summary.EnforcedTotal += count
		}
		if count < minCount {
			continue
		}
		summary.Reasons = append(summary.Reasons, PolicyHitReasonSummary{
			Reason:      reason,
			Count:       count,
			Audit:       audit,
			FirstSeenAt: reasonFirstSeen[reason],
			LastSeenAt:  reasonLastSeen[reason],
		})
	}
	sort.Slice(summary.Reasons, func(i, j int) bool {
		if summary.Reasons[i].Count == summary.Reasons[j].Count {
			return summary.Reasons[i].Reason < summary.Reasons[j].Reason
		}
		return summary.Reasons[i].Count > summary.Reasons[j].Count
	})
	sort.Slice(summary.Routes, func(i, j int) bool {
		if summary.Routes[i].Total == summary.Routes[j].Total {
			if summary.Routes[i].ServiceName == summary.Routes[j].ServiceName {
				return summary.Routes[i].RoutePath < summary.Routes[j].RoutePath
			}
			return summary.Routes[i].ServiceName < summary.Routes[j].ServiceName
		}
		return summary.Routes[i].Total > summary.Routes[j].Total
	})
	return summary
}

func (g *Gateway) PolicyHitWindowSummary(window time.Duration) PolicyHitWindowSummary {
	return g.PolicyHitWindowSummaryWithOptions(window, PolicyHitOptions{})
}

func (g *Gateway) PolicyHitWindowSummaryWithOptions(window time.Duration, options PolicyHitOptions) PolicyHitWindowSummary {
	g.policyStateMu.RLock()
	defer g.policyStateMu.RUnlock()

	mode := NormalizePolicyHitMode(options.Mode)
	serviceNameFilter := strings.TrimSpace(options.ServiceName)
	routePathFilter := strings.TrimSpace(options.RoutePath)
	reasonFilter := strings.TrimSpace(options.Reason)
	minCount := normalizePolicyHitMinCount(options.MinCount)
	if window <= 0 {
		window = 5 * time.Minute
	}
	now := time.Now().UTC()
	since := now.Add(-window)
	summary := PolicyHitWindowSummary{
		Window:        window.String(),
		WindowSeconds: int64(window.Seconds()),
		Since:         since,
	}
	reasons := make(map[string]int)
	reasonFirstSeen := make(map[string]time.Time)
	reasonLastSeen := make(map[string]time.Time)
	routes := make(map[string]PolicyHitRouteSummary)
	for _, event := range g.policyState.Events {
		if event.OccurredAt.Before(since) {
			continue
		}
		if !policyHitEventMatchesFilters(event, serviceNameFilter, routePathFilter) {
			continue
		}
		if !policyHitReasonMatchesFilters(event.Reason, mode, reasonFilter) {
			continue
		}
		summary.Total++
		if isAuditPolicyHitReason(event.Reason) {
			summary.AuditTotal++
		} else {
			summary.EnforcedTotal++
		}
		reasons[event.Reason]++
		reasonFirstSeen[event.Reason] = earliestPolicyHitTime(reasonFirstSeen[event.Reason], event.OccurredAt)
		reasonLastSeen[event.Reason] = latestPolicyHitTime(reasonLastSeen[event.Reason], event.OccurredAt)
		key := event.ServiceName + "|" + event.RoutePath
		entry := routes[key]
		if entry.ByReason == nil {
			entry.ByReason = make(map[string]int)
		}
		entry.ServiceName = event.ServiceName
		entry.RoutePath = event.RoutePath
		entry.Total++
		if isAuditPolicyHitReason(event.Reason) {
			entry.AuditTotal++
		} else {
			entry.EnforcedTotal++
		}
		entry.ByReason[event.Reason]++
		entry.FirstSeenAt = earliestPolicyHitTime(entry.FirstSeenAt, event.OccurredAt)
		entry.LastSeenAt = latestPolicyHitTime(entry.LastSeenAt, event.OccurredAt)
		routes[key] = entry
	}
	for reason, count := range reasons {
		if count < minCount {
			continue
		}
		summary.Reasons = append(summary.Reasons, PolicyHitReasonSummary{
			Reason:      reason,
			Count:       count,
			Audit:       isAuditPolicyHitReason(reason),
			FirstSeenAt: reasonFirstSeen[reason],
			LastSeenAt:  reasonLastSeen[reason],
		})
	}
	sort.Slice(summary.Reasons, func(i, j int) bool {
		if summary.Reasons[i].Count == summary.Reasons[j].Count {
			return summary.Reasons[i].Reason < summary.Reasons[j].Reason
		}
		return summary.Reasons[i].Count > summary.Reasons[j].Count
	})
	if len(summary.Reasons) > 0 {
		summary.TopReason = summary.Reasons[0].Reason
	}
	for _, entry := range routes {
		if entry.Total < minCount {
			continue
		}
		summary.Routes = append(summary.Routes, entry)
	}
	sort.Slice(summary.Routes, func(i, j int) bool {
		if summary.Routes[i].Total == summary.Routes[j].Total {
			if summary.Routes[i].ServiceName == summary.Routes[j].ServiceName {
				return summary.Routes[i].RoutePath < summary.Routes[j].RoutePath
			}
			return summary.Routes[i].ServiceName < summary.Routes[j].ServiceName
		}
		return summary.Routes[i].Total > summary.Routes[j].Total
	})
	if len(summary.Routes) > 0 {
		summary.TopRoutePath = summary.Routes[0].RoutePath
		summary.TopServiceName = summary.Routes[0].ServiceName
	}
	return summary
}

func (g *Gateway) PolicyAlertSummary(window time.Duration, minCount int) PolicyAlertSummary {
	return g.PolicyAlertSummaryAt(time.Now().UTC(), window, minCount)
}

func (g *Gateway) PolicyAlertSummaryWithOptions(window time.Duration, minCount int, options PolicyAlertOptions) PolicyAlertSummary {
	return g.PolicyAlertSummaryAtWithOptions(time.Now().UTC(), window, minCount, options)
}

func (g *Gateway) PolicyAlertSummaryAt(now time.Time, window time.Duration, minCount int) PolicyAlertSummary {
	return g.PolicyAlertSummaryAtWithOptions(now, window, minCount, PolicyAlertOptions{})
}

func (g *Gateway) PolicyAlertSummaryAtWithOptions(now time.Time, window time.Duration, minCount int, options PolicyAlertOptions) PolicyAlertSummary {
	g.policyStateMu.RLock()
	defer g.policyStateMu.RUnlock()

	if window <= 0 {
		window = 5 * time.Minute
	}
	if minCount <= 0 {
		minCount = 3
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	since := now.Add(-window)
	type counter struct {
		serviceName string
		routePath   string
		reason      string
		count       int
	}
	grouped := make(map[string]*counter)
	for _, event := range g.policyState.Events {
		if event.OccurredAt.Before(since) {
			continue
		}
		if !options.IncludeAudit && isAuditPolicyHitReason(event.Reason) {
			continue
		}
		key := event.ServiceName + "|" + event.RoutePath + "|" + event.Reason
		entry := grouped[key]
		if entry == nil {
			entry = &counter{
				serviceName: event.ServiceName,
				routePath:   event.RoutePath,
				reason:      event.Reason,
			}
			grouped[key] = entry
		}
		entry.count++
	}
	summary := PolicyAlertSummary{
		Window:        window.String(),
		WindowSeconds: int64(window.Seconds()),
		MinCount:      minCount,
		BySeverity:    map[string]int{"warning": 0, "elevated": 0, "critical": 0},
	}
	for _, entry := range grouped {
		if entry.count < minCount {
			continue
		}
		severity := "warning"
		if entry.count >= maxInt(minCount*4, 12) {
			severity = "critical"
		} else if entry.count >= maxInt(minCount*2, 6) {
			severity = "elevated"
		}
		summary.Alerts = append(summary.Alerts, PolicyAlert{
			Severity:    severity,
			ServiceName: entry.serviceName,
			RoutePath:   entry.routePath,
			Reason:      entry.reason,
			Count:       entry.count,
			Since:       since,
		})
		summary.BySeverity[severity]++
	}
	sort.Slice(summary.Alerts, func(i, j int) bool {
		if summary.Alerts[i].Count == summary.Alerts[j].Count {
			if summary.Alerts[i].Severity == summary.Alerts[j].Severity {
				if summary.Alerts[i].ServiceName == summary.Alerts[j].ServiceName {
					if summary.Alerts[i].RoutePath == summary.Alerts[j].RoutePath {
						return summary.Alerts[i].Reason < summary.Alerts[j].Reason
					}
					return summary.Alerts[i].RoutePath < summary.Alerts[j].RoutePath
				}
				return summary.Alerts[i].ServiceName < summary.Alerts[j].ServiceName
			}
			return summary.Alerts[i].Severity > summary.Alerts[j].Severity
		}
		return summary.Alerts[i].Count > summary.Alerts[j].Count
	})
	summary.TotalAlerts = len(summary.Alerts)
	return summary
}

func isAuditPolicyHitReason(reason string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(reason)), "_audit")
}

func NormalizePolicyHitMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", PolicyHitModeAll:
		return PolicyHitModeAll
	case PolicyHitModeEnforced:
		return PolicyHitModeEnforced
	case PolicyHitModeAudit:
		return PolicyHitModeAudit
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func normalizePolicyHitMinCount(minCount int) int {
	if minCount <= 0 {
		return 1
	}
	return minCount
}

func policyHitReasonMatchesMode(reason string, mode string) bool {
	switch NormalizePolicyHitMode(mode) {
	case PolicyHitModeAudit:
		return isAuditPolicyHitReason(reason)
	case PolicyHitModeEnforced:
		return !isAuditPolicyHitReason(reason)
	default:
		return true
	}
}

func policyHitReasonMatchesFilters(reason string, mode string, reasonFilter string) bool {
	if strings.TrimSpace(reasonFilter) != "" && strings.TrimSpace(reason) != strings.TrimSpace(reasonFilter) {
		return false
	}
	return policyHitReasonMatchesMode(reason, mode)
}

func policyHitRouteMatchesFilters(entry policyHitRouteRuntimeState, serviceNameFilter string, routePathFilter string) bool {
	if strings.TrimSpace(serviceNameFilter) != "" && strings.TrimSpace(entry.ServiceName) != strings.TrimSpace(serviceNameFilter) {
		return false
	}
	if strings.TrimSpace(routePathFilter) != "" && strings.TrimSpace(entry.RoutePath) != strings.TrimSpace(routePathFilter) {
		return false
	}
	return true
}

func policyHitEventMatchesFilters(event policyHitEvent, serviceNameFilter string, routePathFilter string) bool {
	if strings.TrimSpace(serviceNameFilter) != "" && strings.TrimSpace(event.ServiceName) != strings.TrimSpace(serviceNameFilter) {
		return false
	}
	if strings.TrimSpace(routePathFilter) != "" && strings.TrimSpace(event.RoutePath) != strings.TrimSpace(routePathFilter) {
		return false
	}
	return true
}

func earliestPolicyHitTime(current time.Time, candidate time.Time) time.Time {
	if candidate.IsZero() {
		return current
	}
	if current.IsZero() || candidate.Before(current) {
		return candidate
	}
	return current
}

func latestPolicyHitTime(current time.Time, candidate time.Time) time.Time {
	if candidate.IsZero() {
		return current
	}
	if current.IsZero() || candidate.After(current) {
		return candidate
	}
	return current
}

func (g *Gateway) trimPolicyHitEventsLocked(now time.Time) {
	const maxPolicyHitRetention = 24 * time.Hour
	if len(g.policyState.Events) == 0 {
		return
	}
	cutoff := now.Add(-maxPolicyHitRetention)
	trim := 0
	for trim < len(g.policyState.Events) && g.policyState.Events[trim].OccurredAt.Before(cutoff) {
		trim++
	}
	if trim > 0 {
		g.policyState.Events = append([]policyHitEvent(nil), g.policyState.Events[trim:]...)
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
