package api

func clientAddResponseData(summary map[string]interface{}, event ClientLifecycleEvent, issue clientAPIKeyIssue) map[string]interface{} {
	data := issue.responseFields()
	data["client_id"] = summary["client_id"]
	data["key_fingerprint"] = event.KeyFingerprint
	return data
}

func clientUpdateResponseData(event ClientLifecycleEvent) map[string]interface{} {
	return map[string]interface{}{
		"client_id":       event.ClientID,
		"key_fingerprint": event.KeyFingerprint,
		"name":            event.Name,
		"group":           event.Group,
		"scopes":          event.Scopes,
		"tags":            event.Tags,
		"enabled":         event.Enabled,
	}
}

func clientRemoveResponseData(event ClientLifecycleEvent) map[string]interface{} {
	return map[string]interface{}{
		"client_id":       event.ClientID,
		"key_fingerprint": event.KeyFingerprint,
	}
}

func clientRotateResponseData(event ClientLifecycleEvent, issue clientAPIKeyIssue) map[string]interface{} {
	data := issue.responseFields()
	data["client_id"] = event.ClientID
	data["old_key_fingerprint"] = event.OldKeyFingerprint
	data["key_fingerprint"] = event.KeyFingerprint
	return data
}

func clientStatusResponseData(event ClientLifecycleEvent) map[string]interface{} {
	return map[string]interface{}{
		"client_id":        event.ClientID,
		"key_fingerprint":  event.KeyFingerprint,
		"enabled":          event.Enabled,
		"previous_enabled": event.PreviousEnabled,
	}
}
