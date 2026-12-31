package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

type proposalQueueDigestInput struct {
	Queue []struct {
		ID                  string   `json:"id"`
		Environment         string   `json:"environment"`
		NextAction          string   `json:"next_action"`
		Urgency             string   `json:"urgency"`
		SLABreached         bool     `json:"sla_breached"`
		SLAAgeSeconds       int64    `json:"sla_age_seconds"`
		SLAThresholdSeconds int64    `json:"sla_threshold_seconds"`
		ReadyForApply       bool     `json:"ready_for_apply"`
		PriorityScore       int      `json:"priority_score"`
		PriorityReason      string   `json:"priority_reason"`
		ReadyAgeSeconds     int64    `json:"ready_age_seconds"`
		BlockerCount        int      `json:"blocker_count"`
		Blockers            []string `json:"blockers"`
	} `json:"queue"`
	Summary map[string]interface{} `json:"summary"`
}

type proposalBlockedDigestInput struct {
	BlockedProposalCount int `json:"blocked_proposal_count"`
	Blockers             []struct {
		Reason      string   `json:"reason"`
		Count       int      `json:"count"`
		ProposalIDs []string `json:"proposal_ids"`
	} `json:"blockers"`
}

type proposalBatchBlockedSummaryInput struct {
	Queue []struct {
		ID            string   `json:"id"`
		Action        string   `json:"action"`
		Status        string   `json:"status"`
		Environment   string   `json:"environment"`
		NextAction    string   `json:"next_action"`
		ReadyForApply bool     `json:"ready_for_apply"`
		BlockerCount  int      `json:"blocker_count"`
		Blockers      []string `json:"blockers"`
	} `json:"queue"`
	Summary map[string]interface{} `json:"summary"`
}

func buildProposalQueueDigest(queueResp, blockedResp []byte) ([]byte, error) {
	var queue proposalQueueDigestInput
	if err := json.Unmarshal(queueResp, &queue); err != nil {
		return nil, fmt.Errorf("failed to decode proposal queue: %w", err)
	}
	var blocked proposalBlockedDigestInput
	if err := json.Unmarshal(blockedResp, &blocked); err != nil {
		return nil, fmt.Errorf("failed to decode blocked proposal report: %w", err)
	}

	topReady := make([]map[string]interface{}, 0)
	topBlocked := make([]map[string]interface{}, 0)
	topSLABreaches := make([]map[string]interface{}, 0)
	for _, item := range queue.Queue {
		entry := map[string]interface{}{
			"proposal_id":           item.ID,
			"environment":           item.Environment,
			"next_action":           item.NextAction,
			"urgency":               item.Urgency,
			"sla_breached":          item.SLABreached,
			"sla_age_seconds":       item.SLAAgeSeconds,
			"sla_threshold_seconds": item.SLAThresholdSeconds,
			"priority_score":        item.PriorityScore,
			"priority_reason":       item.PriorityReason,
		}
		if item.SLABreached {
			topSLABreaches = append(topSLABreaches, entry)
		}
		if item.ReadyForApply {
			entry["ready_age_seconds"] = item.ReadyAgeSeconds
			topReady = append(topReady, entry)
			continue
		}
		primaryBlocker := ""
		if len(item.Blockers) > 0 {
			primaryBlocker = item.Blockers[0]
		}
		entry["blocker_count"] = item.BlockerCount
		entry["primary_blocker"] = primaryBlocker
		topBlocked = append(topBlocked, entry)
	}

	sort.SliceStable(topReady, func(i, j int) bool {
		ii, _ := topReady[i]["ready_age_seconds"].(int64)
		jj, _ := topReady[j]["ready_age_seconds"].(int64)
		return ii > jj
	})
	sort.SliceStable(topBlocked, func(i, j int) bool {
		ii, _ := topBlocked[i]["priority_score"].(int)
		jj, _ := topBlocked[j]["priority_score"].(int)
		return ii > jj
	})
	sort.SliceStable(topSLABreaches, func(i, j int) bool {
		ii, _ := topSLABreaches[i]["sla_age_seconds"].(int64)
		jj, _ := topSLABreaches[j]["sla_age_seconds"].(int64)
		return ii > jj
	})
	if len(topReady) > 5 {
		topReady = topReady[:5]
	}
	if len(topBlocked) > 5 {
		topBlocked = topBlocked[:5]
	}
	if len(topSLABreaches) > 5 {
		topSLABreaches = topSLABreaches[:5]
	}

	topBlockers := make([]map[string]interface{}, 0, len(blocked.Blockers))
	for _, blocker := range blocked.Blockers {
		topBlockers = append(topBlockers, map[string]interface{}{
			"reason":       blocker.Reason,
			"count":        blocker.Count,
			"proposal_ids": blocker.ProposalIDs,
		})
	}
	if len(topBlockers) > 5 {
		topBlockers = topBlockers[:5]
	}

	result := map[string]interface{}{
		"generated_at":           time.Now().UTC(),
		"queue_summary":          queue.Summary,
		"blocked_proposal_count": blocked.BlockedProposalCount,
		"top_ready":              topReady,
		"top_blocked":            topBlocked,
		"attention_required": map[string]interface{}{
			"top_sla_breaches": topSLABreaches,
			"sla_breach_count": func() interface{} {
				if queue.Summary == nil {
					return 0
				}
				if count, ok := queue.Summary["sla_breach_count"]; ok {
					return count
				}
				return len(topSLABreaches)
			}(),
			"sla_breaches_by_environment": func() interface{} {
				if queue.Summary == nil {
					return map[string]interface{}{}
				}
				if byEnv, ok := queue.Summary["sla_breaches_by_environment"]; ok {
					return byEnv
				}
				return map[string]interface{}{}
			}(),
			"oldest_sla_breach": func() interface{} {
				if queue.Summary == nil {
					return map[string]interface{}{}
				}
				if oldest, ok := queue.Summary["oldest_sla_breach"]; ok {
					return oldest
				}
				return map[string]interface{}{}
			}(),
		},
		"top_blockers": topBlockers,
	}
	return json.MarshalIndent(result, "", "  ")
}
