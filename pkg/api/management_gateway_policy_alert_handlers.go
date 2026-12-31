package api

import (
	"net/http"
	"time"

	"github.com/bhangun/iket/pkg/core/gateway"
)

func (api *ManagementAPI) getGatewayPolicyHits(w http.ResponseWriter, r *http.Request) {
	options, err := parseGatewayPolicyHitOptionsQuery(r)
	if err != nil {
		api.writeManagedError(w, err, http.StatusBadRequest)
		return
	}
	summary := api.gateway.PolicyHitSummaryWithOptions(options)
	window, windowSource := parseGatewayWindowQuery(r, 5*time.Minute, "5m")
	recent := api.gateway.PolicyHitWindowSummaryWithOptions(window, options)
	recent.Window = windowSource
	api.writeJSON(w, map[string]interface{}{
		"mode":           options.Mode,
		"service_name":   options.ServiceName,
		"route_path":     options.RoutePath,
		"reason":         options.Reason,
		"min_count":      options.MinCount,
		"total":          summary.Total,
		"enforced_total": summary.EnforcedTotal,
		"audit_total":    summary.AuditTotal,
		"updated_at":     summary.UpdatedAt,
		"reasons":        summary.Reasons,
		"routes":         summary.Routes,
		"recent_window":  recent,
	})
}

func (api *ManagementAPI) getGatewayPolicyAlerts(w http.ResponseWriter, r *http.Request) {
	window, windowSource, minCount, includeAudit := parseGatewayPolicyAlertQuery(r)
	summary := api.gateway.PolicyAlertSummaryWithOptions(window, minCount, gateway.PolicyAlertOptions{IncludeAudit: includeAudit})
	summary.Window = windowSource
	api.writeJSON(w, summary)
}

func (api *ManagementAPI) notifyGatewayPolicyAlerts(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	window, windowSource, minCount, includeAudit := parseGatewayPolicyAlertQuery(r)
	summary := api.gateway.PolicyAlertSummaryWithOptions(window, minCount, gateway.PolicyAlertOptions{IncludeAudit: includeAudit})
	summary.Window = windowSource
	summary = api.filterPolicyAlertSummaryBySnooze(summary, now)

	digestDeliveries := 0
	if summary.TotalAlerts > 0 {
		digestPayload := managementWebhookEvent{
			Event:      "gateway.policy_alert_digest",
			OccurredAt: now,
			Data: map[string]interface{}{
				"window":         summary.Window,
				"window_seconds": summary.WindowSeconds,
				"min_count":      summary.MinCount,
				"total_alerts":   summary.TotalAlerts,
				"by_severity":    summary.BySeverity,
				"alerts":         summary.Alerts,
			},
		}
		digestDeliveries = api.emitManagementEvent(digestPayload)
	}

	alertDeliveries := 0
	for _, alert := range summary.Alerts {
		alertDeliveries += api.emitManagementEvent(managementWebhookEvent{
			Event:      "gateway.policy_alert",
			OccurredAt: now,
			Data: map[string]interface{}{
				"window":         summary.Window,
				"window_seconds": summary.WindowSeconds,
				"min_count":      summary.MinCount,
				"severity":       alert.Severity,
				"service_name":   alert.ServiceName,
				"route_path":     alert.RoutePath,
				"reason":         alert.Reason,
				"count":          alert.Count,
				"since":          alert.Since,
			},
		})
	}

	api.writeJSON(w, map[string]interface{}{
		"window":            summary.Window,
		"min_count":         summary.MinCount,
		"total_alerts":      summary.TotalAlerts,
		"digest_deliveries": digestDeliveries,
		"alert_deliveries":  alertDeliveries,
		"alerts":            summary.Alerts,
	})
}
