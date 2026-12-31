package api

type limitClassDigestProfileInspection struct {
	WebhookName       string                   `json:"webhook_name"`
	WebhookURL        string                   `json:"webhook_url,omitempty"`
	ProfileName       string                   `json:"profile_name,omitempty"`
	TargetType        string                   `json:"target_type"`
	ProfileChain      []string                 `json:"profile_chain,omitempty"`
	Profile           string                   `json:"profile,omitempty"`
	AppliedProfiles   []map[string]interface{} `json:"applied_profiles"`
	EffectiveProfile  map[string]interface{}   `json:"effective_profile"`
	FieldSources      map[string]string        `json:"field_sources"`
	AvailableProfiles []string                 `json:"available_profiles"`
}

type limitClassDigestProfileDiff struct {
	From          limitClassDigestProfileInspection                `json:"from"`
	To            limitClassDigestProfileInspection                `json:"to"`
	ChangedFields map[string]limitClassDigestProfileFieldDiffEntry `json:"changed_fields"`
}

type limitClassDigestProfileFieldDiffEntry struct {
	FromValue  interface{} `json:"from_value"`
	ToValue    interface{} `json:"to_value"`
	FromSource string      `json:"from_source,omitempty"`
	ToSource   string      `json:"to_source,omitempty"`
}

type limitClassDigestProfileExplanation struct {
	Inspection  limitClassDigestProfileInspection     `json:"inspection"`
	Field       string                                `json:"field"`
	FinalValue  interface{}                           `json:"final_value"`
	FinalSource string                                `json:"final_source,omitempty"`
	Stages      []limitClassDigestProfileExplainStage `json:"stages"`
}

type limitClassDigestProfileExplainStage struct {
	Stage   string      `json:"stage"`
	Source  string      `json:"source"`
	Value   interface{} `json:"value"`
	Changed bool        `json:"changed"`
}

type limitClassDigestProfileExplanationDiff struct {
	Field         string                                             `json:"field"`
	From          limitClassDigestProfileExplanation                 `json:"from"`
	To            limitClassDigestProfileExplanation                 `json:"to"`
	FinalChanged  bool                                               `json:"final_changed"`
	ChangedStages map[string]limitClassDigestProfileExplainDiffStage `json:"changed_stages"`
}

type limitClassDigestProfileExplainDiffStage struct {
	FromValue  interface{} `json:"from_value"`
	ToValue    interface{} `json:"to_value"`
	FromSource string      `json:"from_source,omitempty"`
	ToSource   string      `json:"to_source,omitempty"`
}

type limitClassDigestProfileExplanationBundle struct {
	Inspection   limitClassDigestProfileInspection             `json:"inspection"`
	Bundles      []string                                      `json:"bundles,omitempty"`
	Fields       []string                                      `json:"fields"`
	Explanations map[string]limitClassDigestProfileExplanation `json:"explanations"`
}

type limitClassDigestProfileExplanationBundleDiff struct {
	Bundles                 []string                                          `json:"bundles,omitempty"`
	DiffProfiles            []string                                          `json:"diff_profiles,omitempty"`
	FromRole                string                                            `json:"from_role,omitempty"`
	ToRole                  string                                            `json:"to_role,omitempty"`
	Fields                  []string                                          `json:"fields"`
	From                    limitClassDigestProfileInspection                 `json:"from"`
	To                      limitClassDigestProfileInspection                 `json:"to"`
	FieldDiffs              map[string]limitClassDigestProfileExplanationDiff `json:"field_diffs"`
	ChangedFields           []string                                          `json:"changed_fields"`
	UnexpectedChangedFields []string                                          `json:"unexpected_changed_fields,omitempty"`
	AssertionFailures       []limitClassDigestProfileAssertionFailure         `json:"assertion_failures,omitempty"`
}

type limitClassDigestProfileAssertionFailure struct {
	Side     string      `json:"side"`
	Field    string      `json:"field"`
	Rule     string      `json:"rule,omitempty"`
	Expected interface{} `json:"expected"`
	Actual   interface{} `json:"actual"`
}

type limitClassDigestAssertionGroupResult struct {
	Expected interface{}
	Actual   interface{}
	Passed   bool
}

type limitClassDigestAssertionPresetInspection struct {
	PresetName       string                   `json:"preset_name"`
	PresetChain      []string                 `json:"preset_chain,omitempty"`
	AppliedPresets   []map[string]interface{} `json:"applied_presets"`
	EffectivePreset  map[string]interface{}   `json:"effective_preset"`
	RuleSources      []string                 `json:"rule_sources,omitempty"`
	GroupSources     []string                 `json:"group_sources,omitempty"`
	AvailablePresets []string                 `json:"available_presets"`
}

type limitClassDigestAssertionPresetExplanation struct {
	Inspection limitClassDigestAssertionPresetInspection `json:"inspection"`
	Kind       string                                    `json:"kind"`
	FinalValue interface{}                               `json:"final_value"`
	Stages     []limitClassDigestProfileExplainStage     `json:"stages"`
}

type limitClassDigestAssertionPresetDiff struct {
	From          limitClassDigestAssertionPresetInspection        `json:"from"`
	To            limitClassDigestAssertionPresetInspection        `json:"to"`
	ChangedFields map[string]limitClassDigestProfileFieldDiffEntry `json:"changed_fields"`
}

type limitClassDigestAssertionPresetExplanationDiff struct {
	Kind          string                                             `json:"kind"`
	From          limitClassDigestAssertionPresetExplanation         `json:"from"`
	To            limitClassDigestAssertionPresetExplanation         `json:"to"`
	FinalChanged  bool                                               `json:"final_changed"`
	ChangedStages map[string]limitClassDigestProfileExplainDiffStage `json:"changed_stages"`
}

type limitClassDigestAssertionPresetExplanationBundle struct {
	Inspection   limitClassDigestAssertionPresetInspection             `json:"inspection"`
	Kinds        []string                                              `json:"kinds"`
	Explanations map[string]limitClassDigestAssertionPresetExplanation `json:"explanations"`
}

type limitClassDigestAssertionPresetExplanationBundleDiff struct {
	Bundles                []string                                                  `json:"bundles,omitempty"`
	DiffProfiles           []string                                                  `json:"diff_profiles,omitempty"`
	Kinds                  []string                                                  `json:"kinds"`
	From                   limitClassDigestAssertionPresetInspection                 `json:"from"`
	To                     limitClassDigestAssertionPresetInspection                 `json:"to"`
	KindDiffs              map[string]limitClassDigestAssertionPresetExplanationDiff `json:"kind_diffs"`
	ChangedKinds           []string                                                  `json:"changed_kinds"`
	UnexpectedChangedKinds []string                                                  `json:"unexpected_changed_kinds,omitempty"`
	AssertionFailures      []limitClassDigestProfileAssertionFailure                 `json:"assertion_failures,omitempty"`
}

type limitClassDigestAssertionGroupPresetInspection struct {
	PresetName       string                   `json:"preset_name"`
	PresetChain      []string                 `json:"preset_chain,omitempty"`
	AppliedPresets   []map[string]interface{} `json:"applied_presets"`
	EffectivePreset  map[string]interface{}   `json:"effective_preset"`
	GroupSources     []string                 `json:"group_sources,omitempty"`
	AvailablePresets []string                 `json:"available_presets"`
}

type limitClassDigestAssertionGroupPresetExplanation struct {
	Inspection limitClassDigestAssertionGroupPresetInspection `json:"inspection"`
	Kind       string                                         `json:"kind"`
	FinalValue interface{}                                    `json:"final_value"`
	Stages     []limitClassDigestProfileExplainStage          `json:"stages"`
}

type limitClassDigestAssertionGroupPresetExplanationDiff struct {
	Kind          string                                             `json:"kind"`
	From          limitClassDigestAssertionGroupPresetExplanation    `json:"from"`
	To            limitClassDigestAssertionGroupPresetExplanation    `json:"to"`
	FinalChanged  bool                                               `json:"final_changed"`
	ChangedStages map[string]limitClassDigestProfileExplainDiffStage `json:"changed_stages"`
}

type limitClassDigestAssertionGroupPresetExplanationBundle struct {
	Bundles      []string                                                   `json:"bundles,omitempty"`
	Presets      []string                                                   `json:"presets"`
	Explanations map[string]limitClassDigestAssertionGroupPresetExplanation `json:"explanations"`
}

type limitClassDigestAssertionGroupPresetExplanationBundleDiff struct {
	Bundles        []string                                                       `json:"bundles,omitempty"`
	Presets        []string                                                       `json:"presets"`
	PresetDiffs    map[string]limitClassDigestAssertionGroupPresetExplanationDiff `json:"preset_diffs"`
	ChangedPresets []string                                                       `json:"changed_presets"`
}
