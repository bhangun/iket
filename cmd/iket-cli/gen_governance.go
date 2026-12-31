package main

import "strings"

// applyGovernancePreset applies the named mutation-policy defaults to a config map.
// Unknown and empty preset names intentionally disable the policy, preserving the
// generator's existing default behavior.
func applyGovernancePreset(policy map[string]interface{}, preset string) {
	switch strings.TrimSpace(strings.ToLower(preset)) {
	case "strict":
		policy["enabled"] = true
		policy["enforcedScopes"] = []string{"all"}
		policy["requireLabel"] = true
		policy["requireNoteForHighImpact"] = true
		policy["requireChangeRefForHighImpact"] = true
		policy["requireDifferentReviewerForProposals"] = true
		policy["minApproversForHighImpactProposals"] = 1
	case "standard":
		policy["enabled"] = true
		policy["enforcedScopes"] = []string{"all"}
		policy["requireLabel"] = true
		policy["requireNoteForHighImpact"] = false
		policy["requireChangeRefForHighImpact"] = false
		policy["requireDifferentReviewerForProposals"] = false
		policy["minApproversForHighImpactProposals"] = 0
	default:
		policy["enabled"] = false
	}
}
