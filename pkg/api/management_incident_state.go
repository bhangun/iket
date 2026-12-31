package api

import "time"

// reconcileGatewayPolicyAlertNotifications is intentionally disabled while
// policy-alert aggregation is unavailable in the phase-based runtime.
func (api *ManagementAPI) reconcileGatewayPolicyAlertNotifications(now time.Time) {}
