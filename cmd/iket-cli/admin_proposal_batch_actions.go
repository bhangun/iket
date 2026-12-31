package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"gopkg.in/yaml.v3"
)

func loadProposalQueueDigest(environment, status, nextAction, urgency string, readyOnly, blockedOnly bool, limit int) ([]byte, error) {
	if readyOnly && blockedOnly {
		return nil, fmt.Errorf("--ready-only and --blocked-only cannot be used together")
	}
	queuePath := "/api/v1/proposals/queue"
	queuePath = appendQueryParam(queuePath, "environment", environment)
	queuePath = appendQueryParam(queuePath, "status", status)
	queuePath = appendQueryParam(queuePath, "next_action", nextAction)
	queuePath = appendQueryParam(queuePath, "urgency", urgency)
	if readyOnly {
		queuePath = appendQueryParam(queuePath, "ready", "true")
	}
	if blockedOnly {
		queuePath = appendQueryParam(queuePath, "ready", "false")
	}
	if limit > 0 {
		queuePath = appendQueryParam(queuePath, "limit", fmt.Sprintf("%d", limit))
	}
	queueResp, err := apiClient.Do("GET", queuePath, nil)
	if err != nil {
		return nil, err
	}

	blockedPath := "/api/v1/proposals/queue/blocked-report"
	blockedPath = appendQueryParam(blockedPath, "environment", environment)
	blockedPath = appendQueryParam(blockedPath, "status", status)
	blockedResp, err := apiClient.Do("GET", blockedPath, nil)
	if err != nil {
		return nil, err
	}

	return buildProposalQueueDigest(queueResp, blockedResp)
}

func writeStructuredOutputFile(outputPath string, payload []byte, label string) error {
	var content interface{}
	if err := json.Unmarshal(payload, &content); err != nil {
		return fmt.Errorf("failed to decode %s: %w", label, err)
	}
	var (
		output []byte
		err    error
	)
	if strings.HasSuffix(strings.ToLower(outputPath), ".yaml") || strings.HasSuffix(strings.ToLower(outputPath), ".yml") {
		output, err = yaml.Marshal(content)
		if err != nil {
			return fmt.Errorf("failed to encode %s as yaml: %w", label, err)
		}
	} else {
		output, err = json.MarshalIndent(content, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to encode %s as json: %w", label, err)
		}
	}
	if err := os.WriteFile(outputPath, output, 0644); err != nil {
		return fmt.Errorf("failed to write %s export: %w", label, err)
	}
	return nil
}

func buildProposalBatchMutationPath(dryRun bool, action, reviewer, reviewNote, environment, status, nextAction, urgency string, limit int) (string, error) {
	action = strings.TrimSpace(strings.ToLower(action))
	var path string
	switch action {
	case "approve":
		path = appendMutationOptions("/api/v1/proposals/queue/approve-ready", dryRun)
	case "apply":
		path = appendMutationOptions("/api/v1/proposals/queue/apply-ready", dryRun)
	default:
		return "", fmt.Errorf("--action must be approve or apply")
	}
	path = appendProposalReviewOptions(path, reviewer, reviewNote)
	path = appendQueryParam(path, "environment", environment)
	path = appendQueryParam(path, "status", status)
	path = appendQueryParam(path, "next_action", nextAction)
	path = appendQueryParam(path, "urgency", urgency)
	if limit > 0 {
		path = appendQueryParam(path, "limit", fmt.Sprintf("%d", limit))
	}
	return path, nil
}

func validateProposalBatchActOptions(action, view, outputPath string) (string, string, error) {
	action = strings.TrimSpace(strings.ToLower(action))
	view = strings.TrimSpace(strings.ToLower(view))
	switch action {
	case "approve", "apply", "blocked", "explain":
		return action, view, nil
	case "export":
		if strings.TrimSpace(outputPath) == "" {
			return "", "", fmt.Errorf("--output is required when --action export")
		}
		if view == "" {
			view = "queue"
		}
		return action, view, nil
	default:
		return "", "", fmt.Errorf("--action must be approve, apply, blocked, explain, or export")
	}
}

func executeProposalBatchAction(action, view, outputPath, reviewer, reviewNote, environment, status, nextAction, urgency string, readyOnly, blockedOnly bool, limit int, dryRun bool) error {
	normalizedAction, normalizedView, err := validateProposalBatchActOptions(action, view, outputPath)
	if err != nil {
		return err
	}
	switch normalizedAction {
	case "approve", "apply":
		path, err := buildProposalBatchMutationPath(dryRun, normalizedAction, reviewer, reviewNote, environment, status, nextAction, urgency, limit)
		if err != nil {
			return err
		}
		resp, err := apiClient.Do("POST", path, nil)
		if err != nil {
			return err
		}
		printResponse(resp)
		return nil
	case "blocked", "explain":
		payload, _, err := loadProposalBatchView(normalizedAction, environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return err
		}
		printResponse(payload)
		return nil
	case "export":
		payload, label, err := loadProposalBatchView(normalizedView, environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return err
		}
		if err := writeStructuredOutputFile(outputPath, payload, label); err != nil {
			return err
		}
		fmt.Printf("Exported %s to %s\n", label, outputPath)
		return nil
	default:
		return fmt.Errorf("unsupported batch action %q", normalizedAction)
	}
}

func buildProposalQueuePath(environment, status, nextAction, urgency string, readyOnly, blockedOnly bool, limit int) (string, error) {
	if readyOnly && blockedOnly {
		return "", fmt.Errorf("--ready-only and --blocked-only cannot be used together")
	}
	path := "/api/v1/proposals/queue"
	path = appendQueryParam(path, "environment", environment)
	path = appendQueryParam(path, "status", status)
	path = appendQueryParam(path, "next_action", nextAction)
	path = appendQueryParam(path, "urgency", urgency)
	if readyOnly {
		path = appendQueryParam(path, "ready", "true")
	}
	if blockedOnly {
		path = appendQueryParam(path, "ready", "false")
	}
	if limit > 0 {
		path = appendQueryParam(path, "limit", fmt.Sprintf("%d", limit))
	}
	return path, nil
}

func loadProposalBatchView(view, environment, status, nextAction, urgency string, readyOnly, blockedOnly bool, limit int) ([]byte, string, error) {
	view = strings.TrimSpace(strings.ToLower(view))
	switch view {
	case "", "queue":
		path, err := buildProposalQueuePath(environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return nil, "", err
		}
		resp, err := apiClient.Do("GET", path, nil)
		if err != nil {
			return nil, "", err
		}
		return resp, "proposal batch queue", nil
	case "digest":
		resp, err := loadProposalQueueDigest(environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return nil, "", err
		}
		return resp, "proposal batch digest", nil
	case "blocked":
		path, err := buildProposalQueuePath(environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return nil, "", err
		}
		resp, err := apiClient.Do("GET", path, nil)
		if err != nil {
			return nil, "", err
		}
		blocked, err := buildProposalBatchBlockedView(resp)
		if err != nil {
			return nil, "", err
		}
		return blocked, "proposal batch blocked report", nil
	case "explain":
		path, err := buildProposalQueuePath(environment, status, nextAction, urgency, readyOnly, blockedOnly, limit)
		if err != nil {
			return nil, "", err
		}
		resp, err := apiClient.Do("GET", path, nil)
		if err != nil {
			return nil, "", err
		}
		explain, err := buildProposalBatchExplainView(resp)
		if err != nil {
			return nil, "", err
		}
		return explain, "proposal batch explanation", nil
	default:
		return nil, "", fmt.Errorf("--view must be queue, digest, blocked, or explain")
	}
}
