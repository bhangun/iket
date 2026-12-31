package main

import (
	"reflect"
	"testing"
)

func TestApplyGovernancePreset(t *testing.T) {
	tests := []struct {
		name   string
		preset string
		want   map[string]interface{}
	}{
		{
			name:   "strict",
			preset: "strict",
			want: map[string]interface{}{
				"enabled": true,
				"enforcedScopes": []string{"all"},
				"requireLabel": true,
				"requireNoteForHighImpact": true,
				"requireChangeRefForHighImpact": true,
				"requireDifferentReviewerForProposals": true,
				"minApproversForHighImpactProposals": 1,
			},
		},
		{
			name:   "standard",
			preset: "standard",
			want: map[string]interface{}{
				"enabled": true,
				"enforcedScopes": []string{"all"},
				"requireLabel": true,
				"requireNoteForHighImpact": false,
				"requireChangeRefForHighImpact": false,
				"requireDifferentReviewerForProposals": false,
				"minApproversForHighImpactProposals": 0,
			},
		},
		{
			name:   "case and whitespace normalized",
			preset: "  STRICT  ",
			want: map[string]interface{}{
				"enabled": true,
				"enforcedScopes": []string{"all"},
				"requireLabel": true,
				"requireNoteForHighImpact": true,
				"requireChangeRefForHighImpact": true,
				"requireDifferentReviewerForProposals": true,
				"minApproversForHighImpactProposals": 1,
			},
		},
		{
			name:   "unknown preset disables policy",
			preset: "custom",
			want: map[string]interface{}{"enabled": false},
		},
		{
			name:   "empty preset disables policy",
			preset: "",
			want: map[string]interface{}{"enabled": false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := make(map[string]interface{})
			applyGovernancePreset(got, tt.preset)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("applyGovernancePreset(%q) = %#v, want %#v", tt.preset, got, tt.want)
			}
		})
	}
}

func TestApplyGovernancePresetPreservesUnrelatedPolicyFields(t *testing.T) {
	policy := map[string]interface{}{"customExtension": "preserved"}

	applyGovernancePreset(policy, "standard")

	if policy["customExtension"] != "preserved" {
		t.Fatalf("expected unrelated policy field to be preserved, got %#v", policy)
	}
	if policy["enabled"] != true {
		t.Fatalf("expected standard preset to enable policy, got %#v", policy["enabled"])
	}
}
