package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

func buildProposalBatchBlockedView(queueResp []byte) ([]byte, error) {
	var queue proposalBatchBlockedSummaryInput
	if err := json.Unmarshal(queueResp, &queue); err != nil {
		return nil, fmt.Errorf("failed to decode proposal queue: %w", err)
	}

	type blockerGroup struct {
		Reason      string   `json:"reason"`
		Count       int      `json:"count"`
		ProposalIDs []string `json:"proposal_ids"`
	}

	index := map[string]*blockerGroup{}
	byNextAction := map[string]int{}
	byAction := map[string]int{}
	blockedProposalIDs := make([]string, 0)

	for _, item := range queue.Queue {
		if item.ReadyForApply || len(item.Blockers) == 0 {
			continue
		}
		blockedProposalIDs = append(blockedProposalIDs, item.ID)
		nextActionKey := strings.TrimSpace(item.NextAction)
		if nextActionKey == "" {
			nextActionKey = "unknown"
		}
		byNextAction[nextActionKey]++
		actionKey := strings.TrimSpace(item.Action)
		if actionKey == "" {
			actionKey = "unknown"
		}
		byAction[actionKey]++
		for _, blocker := range item.Blockers {
			group := index[blocker]
			if group == nil {
				group = &blockerGroup{Reason: blocker}
				index[blocker] = group
			}
			group.Count++
			group.ProposalIDs = append(group.ProposalIDs, item.ID)
		}
	}

	blockers := make([]blockerGroup, 0, len(index))
	for _, group := range index {
		blockers = append(blockers, *group)
	}
	sort.SliceStable(blockers, func(i, j int) bool {
		if blockers[i].Count != blockers[j].Count {
			return blockers[i].Count > blockers[j].Count
		}
		return blockers[i].Reason < blockers[j].Reason
	})

	result := map[string]interface{}{
		"generated_at":           time.Now().UTC(),
		"blocked_proposal_count": len(blockedProposalIDs),
		"blocked_proposal_ids":   blockedProposalIDs,
		"by_next_action":         byNextAction,
		"by_action":              byAction,
		"filters":                queue.Summary["filters"],
		"blockers":               blockers,
	}
	return json.MarshalIndent(result, "", "  ")
}

func buildProposalBatchExplainView(queueResp []byte) ([]byte, error) {
	var queue proposalBatchBlockedSummaryInput
	if err := json.Unmarshal(queueResp, &queue); err != nil {
		return nil, fmt.Errorf("failed to decode proposal queue: %w", err)
	}

	explanation := "No proposals matched the current batch filters."
	primaryBlocker := ""
	nextAction := ""
	affectedCount := 0
	affectedProposalIDs := make([]string, 0)
	byNextAction := map[string]int{}
	byBlocker := map[string]int{}
	topBlockerCount := 0
	var filters map[string]interface{}
	if queue.Summary != nil {
		if rawFilters, ok := queue.Summary["filters"].(map[string]interface{}); ok {
			filters = rawFilters
		}
	}

	for _, item := range queue.Queue {
		if item.ReadyForApply {
			continue
		}
		affectedCount++
		affectedProposalIDs = append(affectedProposalIDs, item.ID)
		nextActionKey := strings.TrimSpace(item.NextAction)
		if nextActionKey == "" {
			nextActionKey = "unknown"
		}
		byNextAction[nextActionKey]++
		if nextAction == "" {
			nextAction = nextActionKey
		}
		if len(item.Blockers) > 0 {
			blocker := item.Blockers[0]
			byBlocker[blocker]++
			if primaryBlocker == "" || byBlocker[blocker] > topBlockerCount {
				primaryBlocker = blocker
				topBlockerCount = byBlocker[blocker]
			}
		}
	}

	if affectedCount > 0 {
		switch nextAction {
		case "apply":
			explanation = fmt.Sprintf("%d proposal(s) in this batch are ready to apply.", affectedCount)
		case "needs_approval":
			explanation = fmt.Sprintf("%d proposal(s) are primarily blocked on approval. Record approvals or use batch approve for this slice.", affectedCount)
		case "needs_schedule":
			explanation = fmt.Sprintf("%d proposal(s) are primarily blocked by schedule or maintenance-window constraints.", affectedCount)
		case "needs_verification":
			explanation = fmt.Sprintf("%d proposal(s) are primarily blocked on verification or shadow/canary checks.", affectedCount)
		default:
			explanation = fmt.Sprintf("%d proposal(s) matched this batch slice but are not ready yet.", affectedCount)
		}
	}

	suggestedAction, suggestedCommand := buildProposalBatchSuggestedRemediation(nextAction, filters)
	suggestedSteps := buildProposalBatchSuggestedSteps(nextAction, filters)
	suggestedStepObjects := buildProposalBatchSuggestedStepObjects(nextAction, filters)
	planStatus, currentStepIndex, currentStep := buildProposalBatchPlanState(affectedCount, suggestedStepObjects)
	executionHints := buildProposalBatchExecutionHints(nextAction, filters, suggestedCommand)
	generatedAt := time.Now().UTC()
	planID := fmt.Sprintf("plan-%s", generatedAt.Format("20060102-150405.000000000"))

	result := map[string]interface{}{
		"generated_at":           generatedAt,
		"affected_count":         affectedCount,
		"affected_proposal_ids":  affectedProposalIDs,
		"primary_blocker":        primaryBlocker,
		"next_action":            nextAction,
		"by_next_action":         byNextAction,
		"by_blocker":             byBlocker,
		"filters":                filters,
		"suggested_action":       suggestedAction,
		"suggested_command":      suggestedCommand,
		"suggested_steps":        suggestedSteps,
		"suggested_step_objects": suggestedStepObjects,
		"suggested_plan": map[string]interface{}{
			"plan_id":            planID,
			"generated_at":       generatedAt,
			"summary":            explanation,
			"status":             planStatus,
			"next_action":        nextAction,
			"primary_blocker":    primaryBlocker,
			"current_step_index": currentStepIndex,
			"current_step":       currentStep,
			"execution_hints":    executionHints,
			"step_count":         len(suggestedStepObjects),
			"steps":              suggestedStepObjects,
		},
		"explanation": explanation,
	}
	return json.MarshalIndent(result, "", "  ")
}

func buildProposalBatchSuggestedRemediation(nextAction string, filters map[string]interface{}) (string, string) {
	selectorFlags := proposalBatchSelectorFlags(filters)
	switch nextAction {
	case "apply":
		return "apply_batch", "iket proposal batch act --action apply" + selectorFlags
	case "needs_approval":
		return "approve_batch", "iket proposal batch act --action approve" + selectorFlags
	case "needs_schedule":
		return "inspect_schedule_constraints", "iket proposal batch blocked" + selectorFlags
	case "needs_verification":
		return "inspect_verification_constraints", "iket proposal batch explain" + selectorFlags
	default:
		if strings.TrimSpace(selectorFlags) == "" {
			return "inspect_batch", "iket proposal batch explain"
		}
		return "inspect_batch", "iket proposal batch explain" + selectorFlags
	}
}

func proposalBatchSelectorFlags(filters map[string]interface{}) string {
	if len(filters) == 0 {
		return ""
	}
	parts := make([]string, 0, 5)
	if environment, ok := filters["environment"].(string); ok && strings.TrimSpace(environment) != "" {
		parts = append(parts, "--env "+environment)
	}
	if status, ok := filters["status"].(string); ok && strings.TrimSpace(status) != "" {
		parts = append(parts, "--status "+status)
	}
	if nextAction, ok := filters["next_action"].(string); ok && strings.TrimSpace(nextAction) != "" {
		parts = append(parts, "--next-action "+nextAction)
	}
	if urgency, ok := filters["urgency"].(string); ok && strings.TrimSpace(urgency) != "" {
		parts = append(parts, "--urgency "+urgency)
	}
	if ready, ok := filters["ready"].(bool); ok {
		if ready {
			parts = append(parts, "--ready-only")
		} else {
			parts = append(parts, "--blocked-only")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " " + strings.Join(parts, " ")
}

func buildProposalBatchSuggestedSteps(nextAction string, filters map[string]interface{}) []string {
	stepObjects := buildProposalBatchSuggestedStepObjects(nextAction, filters)
	steps := make([]string, 0, len(stepObjects))
	for _, step := range stepObjects {
		description := strings.TrimSpace(step["description"])
		command := strings.TrimSpace(step["command"])
		if description == "" {
			continue
		}
		if command == "" {
			steps = append(steps, description)
			continue
		}
		steps = append(steps, description+" Command: `"+command+"`.")
	}
	return steps
}

func buildProposalBatchSuggestedStepObjects(nextAction string, filters map[string]interface{}) []map[string]string {
	selectorFlags := proposalBatchSelectorFlags(filters)
	var steps []map[string]string
	switch nextAction {
	case "apply":
		steps = []map[string]string{
			{
				"kind":        "confirm",
				"status":      "pending",
				"description": "Confirm the selected slice is still healthy and expected.",
				"reason":      "Applying a ready batch should follow a final sanity check.",
			},
			{
				"kind":        "preview",
				"status":      "pending",
				"command":     "iket proposal batch act --action apply --dry-run" + selectorFlags,
				"description": "Preview the apply batch before making changes.",
				"reason":      "A dry-run confirms which proposals will be applied.",
			},
			{
				"kind":        "apply",
				"status":      "pending",
				"command":     "iket proposal batch act --action apply" + selectorFlags,
				"description": "Execute the apply batch and include reviewer metadata if required.",
				"reason":      "This performs the selected rollout slice.",
			},
		}
	case "needs_approval":
		steps = []map[string]string{
			{
				"kind":        "inspect",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Review the blocked slice if more context is needed.",
				"reason":      "This confirms the slice is primarily approval-blocked.",
			},
			{
				"kind":        "preview",
				"status":      "pending",
				"command":     "iket proposal batch act --action approve --dry-run" + selectorFlags,
				"description": "Preview the approval batch before recording approvals.",
				"reason":      "A dry-run shows which proposals will receive approvals.",
			},
			{
				"kind":        "approve",
				"status":      "pending",
				"command":     "iket proposal batch act --action approve" + selectorFlags,
				"description": "Record approvals for the selected slice and include reviewer metadata if required.",
				"reason":      "This advances the approval-blocked proposals.",
			},
		}
	case "needs_schedule":
		steps = []map[string]string{
			{
				"kind":        "inspect",
				"status":      "pending",
				"command":     "iket proposal batch blocked" + selectorFlags,
				"description": "Inspect the blocked slice to confirm the scheduling constraint.",
				"reason":      "Blocked summaries help verify window-related constraints.",
			},
			{
				"kind":        "wait",
				"status":      "pending",
				"description": "Review the proposal queue or readiness details once the maintenance window opens.",
				"reason":      "Scheduling blockers usually clear only when time-based policy conditions change.",
			},
			{
				"kind":        "recheck",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Re-run the explanation after the schedule window changes, then apply the batch when it becomes ready.",
				"reason":      "This confirms the slice is no longer schedule-blocked.",
			},
		}
	case "needs_verification":
		steps = []map[string]string{
			{
				"kind":        "inspect",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Inspect verification blockers for the selected slice.",
				"reason":      "Verification blockers often need closer review before rollout can continue.",
			},
			{
				"kind":        "verify",
				"status":      "pending",
				"description": "Run any required verification or shadow/canary checks for the selected slice.",
				"reason":      "These proposals are waiting on verification to pass.",
			},
			{
				"kind":        "recheck",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Re-run the explanation and then preview or apply the batch once verification blockers clear.",
				"reason":      "This confirms the slice is ready for the next rollout action.",
			},
		}
	default:
		steps = []map[string]string{
			{
				"kind":        "inspect",
				"status":      "pending",
				"command":     "iket proposal batch explain" + selectorFlags,
				"description": "Inspect the selected slice for more context.",
				"reason":      "This gives the most direct explanation for the current batch state.",
			},
			{
				"kind":        "summarize",
				"status":      "pending",
				"command":     "iket proposal batch blocked" + selectorFlags,
				"description": "Use grouped blocker counts if you need a broader blocked summary.",
				"reason":      "Blocked summaries help spot dominant failure modes across the slice.",
			},
		}
	}
	for i := range steps {
		steps[i]["step_index"] = fmt.Sprintf("%d", i)
		if i == 0 {
			steps[i]["status"] = "current"
			continue
		}
		if strings.TrimSpace(steps[i]["status"]) == "" {
			steps[i]["status"] = "pending"
		}
	}
	return steps
}

func buildProposalBatchPlanState(affectedCount int, steps []map[string]string) (string, int, map[string]string) {
	if affectedCount == 0 || len(steps) == 0 {
		return "empty", -1, nil
	}
	for i, step := range steps {
		if strings.TrimSpace(step["status"]) == "current" {
			return "pending", i, step
		}
	}
	return "pending", 0, steps[0]
}

func buildProposalBatchExecutionHints(nextAction string, filters map[string]interface{}, suggestedCommand string) map[string]interface{} {
	selectorFlags := proposalBatchSelectorFlags(filters)
	hints := map[string]interface{}{
		"ready_to_execute":   false,
		"requires_reviewer":  false,
		"execution_mode":     "inspection",
		"recommended_action": strings.TrimSpace(nextAction),
		"next_command":       suggestedCommand,
		"dry_run_command":    "",
		"execute_command":    "",
	}
	switch nextAction {
	case "apply":
		hints["ready_to_execute"] = true
		hints["requires_reviewer"] = true
		hints["execution_mode"] = "mutation"
		hints["recommended_action"] = "apply"
		hints["dry_run_command"] = "iket proposal batch act --action apply --dry-run" + selectorFlags
		hints["execute_command"] = "iket proposal batch act --action apply" + selectorFlags
	case "needs_approval":
		hints["ready_to_execute"] = true
		hints["requires_reviewer"] = true
		hints["execution_mode"] = "mutation"
		hints["recommended_action"] = "approve"
		hints["dry_run_command"] = "iket proposal batch act --action approve --dry-run" + selectorFlags
		hints["execute_command"] = "iket proposal batch act --action approve" + selectorFlags
	case "needs_schedule":
		hints["recommended_action"] = "inspect_schedule_constraints"
		hints["next_command"] = "iket proposal batch blocked" + selectorFlags
	case "needs_verification":
		hints["recommended_action"] = "inspect_verification_constraints"
		hints["next_command"] = "iket proposal batch explain" + selectorFlags
	default:
		hints["recommended_action"] = "inspect"
		if strings.TrimSpace(selectorFlags) == "" {
			hints["next_command"] = "iket proposal batch explain"
		} else {
			hints["next_command"] = "iket proposal batch explain" + selectorFlags
		}
	}
	return hints
}
