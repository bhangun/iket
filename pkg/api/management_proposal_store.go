package api

import (
	"fmt"
	"github.com/bhangun/iket/pkg/config"
	coreerrors "github.com/bhangun/iket/pkg/core/errors"
	"sort"
	"strings"
	"time"
)

type configProposalRecord struct {
	ID                       string                 `json:"id"`
	Action                   string                 `json:"action"`
	Status                   string                 `json:"status"`
	CreatedBy                string                 `json:"created_by,omitempty"`
	Environment              string                 `json:"environment,omitempty"`
	PromotedFrom             string                 `json:"promoted_from,omitempty"`
	ConfigHash               string                 `json:"config_hash,omitempty"`
	SourceConfigHash         string                 `json:"source_config_hash,omitempty"`
	CanaryServices           []string               `json:"canary_services,omitempty"`
	CanaryRoutes             []string               `json:"canary_routes,omitempty"`
	CanaryHeaders            []string               `json:"canary_headers,omitempty"`
	CanaryPercent            int                    `json:"canary_percent,omitempty"`
	CanarySteps              []int                  `json:"canary_steps,omitempty"`
	CanaryMinRequests        int                    `json:"canary_min_requests,omitempty"`
	CanaryMaxErrorRate       float64                `json:"canary_max_error_rate,omitempty"`
	CanaryMaxP95Latency      string                 `json:"canary_max_p95_latency,omitempty"`
	CanaryAutoReconcile      bool                   `json:"canary_auto_reconcile,omitempty"`
	CanaryAutoInterval       string                 `json:"canary_auto_interval,omitempty"`
	CanaryAutoReviewer       string                 `json:"canary_auto_reviewer,omitempty"`
	CanaryLastReconciled     time.Time              `json:"canary_last_reconciled,omitempty"`
	CanaryNextReconcile      time.Time              `json:"canary_next_reconcile,omitempty"`
	CanaryBaselineConfig     *config.Config         `json:"canary_baseline_config,omitempty"`
	ShadowVerificationPasses int                    `json:"shadow_verification_passes,omitempty"`
	ShadowLastVerifiedAt     time.Time              `json:"shadow_last_verified_at,omitempty"`
	ShadowLastHealthy        bool                   `json:"shadow_last_healthy,omitempty"`
	ShadowReady              bool                   `json:"shadow_ready,omitempty"`
	ShadowReadyAt            time.Time              `json:"shadow_ready_at,omitempty"`
	Label                    string                 `json:"label,omitempty"`
	Note                     string                 `json:"note,omitempty"`
	ChangeRef                string                 `json:"change_ref,omitempty"`
	Strategy                 string                 `json:"strategy,omitempty"`
	CreatedAt                time.Time              `json:"created_at"`
	NotBefore                time.Time              `json:"not_before,omitempty"`
	ReviewedAt               time.Time              `json:"reviewed_at,omitempty"`
	AppliedAt                time.Time              `json:"applied_at,omitempty"`
	ReviewedBy               string                 `json:"reviewed_by,omitempty"`
	ReviewNote               string                 `json:"review_note,omitempty"`
	Approvals                []proposalApproval     `json:"approvals,omitempty"`
	ExpiredAt                time.Time              `json:"expired_at,omitempty"`
	ExpirationReason         string                 `json:"expiration_reason,omitempty"`
	RequiredApprovals        int                    `json:"required_approvals,omitempty"`
	Summary                  map[string]interface{} `json:"summary,omitempty"`
	Config                   *config.Config         `json:"config"`
	RevisionID               string                 `json:"revision_id,omitempty"`
}

type proposalApproval struct {
	Reviewer   string    `json:"reviewer"`
	ReviewNote string    `json:"review_note,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type configProposalDraft struct {
	Action              string
	Strategy            string
	Proposer            string
	Environment         string
	PromotedFrom        string
	SourceConfigHash    string
	CanaryServices      []string
	CanaryRoutes        []string
	CanaryHeaders       []string
	CanaryPercent       int
	CanarySteps         []int
	CanaryMinRequests   int
	CanaryMaxErrorRate  float64
	CanaryMaxP95Latency string
	CanaryAutoReconcile bool
	CanaryAutoInterval  string
	CanaryAutoReviewer  string
	Label               string
	Note                string
	ChangeRef           string
	NotBefore           time.Time
	RequiredApprovals   int
	Summary             map[string]interface{}
	Config              *config.Config
}

func saveConfigProposal(action, strategy, proposer, environment, promotedFrom, sourceConfigHash string, canaryServices, canaryRoutes, canaryHeaders []string, canaryPercent int, canarySteps []int, canaryMinRequests int, canaryMaxErrorRate float64, canaryMaxP95Latency string, canaryAutoReconcile bool, canaryAutoInterval, canaryAutoReviewer, label, note, changeRef string, notBefore time.Time, requiredApprovals int, summary map[string]interface{}, cfg *config.Config) (string, error) {
	return saveConfigProposalDraft(configProposalDraftFromArgs(action, strategy, proposer, environment, promotedFrom, sourceConfigHash, canaryServices, canaryRoutes, canaryHeaders, canaryPercent, canarySteps, canaryMinRequests, canaryMaxErrorRate, canaryMaxP95Latency, canaryAutoReconcile, canaryAutoInterval, canaryAutoReviewer, label, note, changeRef, notBefore, requiredApprovals, summary, cfg))
}

func (api *ManagementAPI) saveConfigProposal(action, strategy, proposer, environment, promotedFrom, sourceConfigHash string, canaryServices, canaryRoutes, canaryHeaders []string, canaryPercent int, canarySteps []int, canaryMinRequests int, canaryMaxErrorRate float64, canaryMaxP95Latency string, canaryAutoReconcile bool, canaryAutoInterval, canaryAutoReviewer, label, note, changeRef string, notBefore time.Time, requiredApprovals int, summary map[string]interface{}, cfg *config.Config) (string, error) {
	return api.saveConfigProposalDraft(configProposalDraftFromArgs(action, strategy, proposer, environment, promotedFrom, sourceConfigHash, canaryServices, canaryRoutes, canaryHeaders, canaryPercent, canarySteps, canaryMinRequests, canaryMaxErrorRate, canaryMaxP95Latency, canaryAutoReconcile, canaryAutoInterval, canaryAutoReviewer, label, note, changeRef, notBefore, requiredApprovals, summary, cfg))
}

func saveConfigProposalWithStore(store AdminStore, action, strategy, proposer, environment, promotedFrom, sourceConfigHash string, canaryServices, canaryRoutes, canaryHeaders []string, canaryPercent int, canarySteps []int, canaryMinRequests int, canaryMaxErrorRate float64, canaryMaxP95Latency string, canaryAutoReconcile bool, canaryAutoInterval, canaryAutoReviewer, label, note, changeRef string, notBefore time.Time, requiredApprovals int, summary map[string]interface{}, cfg *config.Config) (string, error) {
	return saveConfigProposalDraftWithStore(store, configProposalDraftFromArgs(action, strategy, proposer, environment, promotedFrom, sourceConfigHash, canaryServices, canaryRoutes, canaryHeaders, canaryPercent, canarySteps, canaryMinRequests, canaryMaxErrorRate, canaryMaxP95Latency, canaryAutoReconcile, canaryAutoInterval, canaryAutoReviewer, label, note, changeRef, notBefore, requiredApprovals, summary, cfg))
}

func saveConfigProposalDraft(draft configProposalDraft) (string, error) {
	return saveConfigProposalDraftWithStore(defaultManagementAdminStore(), draft)
}

func (api *ManagementAPI) saveConfigProposalDraft(draft configProposalDraft) (string, error) {
	return saveConfigProposalDraftWithStore(api.effectiveAdminStore(), draft)
}

func saveConfigProposalDraftWithStore(store AdminStore, draft configProposalDraft) (string, error) {
	if draft.Config == nil {
		return "", coreerrors.New(coreerrors.CodeConfigNotAvailable, "Configuration not available")
	}
	store = adminStoreOrDefault(store)
	id := fmt.Sprintf("prp-%s", time.Now().UTC().Format("20060102-150405.000000000"))
	cloned, err := cloneConfig(draft.Config)
	if err != nil {
		return "", err
	}
	configHash, err := configFingerprint(cloned)
	if err != nil {
		return "", err
	}
	record := &configProposalRecord{
		ID:                  id,
		Action:              draft.Action,
		Status:              "pending",
		CreatedBy:           strings.TrimSpace(draft.Proposer),
		Environment:         strings.TrimSpace(draft.Environment),
		PromotedFrom:        strings.TrimSpace(draft.PromotedFrom),
		ConfigHash:          configHash,
		SourceConfigHash:    strings.TrimSpace(draft.SourceConfigHash),
		CanaryServices:      append([]string(nil), draft.CanaryServices...),
		CanaryRoutes:        append([]string(nil), draft.CanaryRoutes...),
		CanaryHeaders:       append([]string(nil), draft.CanaryHeaders...),
		CanaryPercent:       draft.CanaryPercent,
		CanarySteps:         append([]int(nil), draft.CanarySteps...),
		CanaryMinRequests:   draft.CanaryMinRequests,
		CanaryMaxErrorRate:  draft.CanaryMaxErrorRate,
		CanaryMaxP95Latency: strings.TrimSpace(draft.CanaryMaxP95Latency),
		CanaryAutoReconcile: draft.CanaryAutoReconcile,
		CanaryAutoInterval:  strings.TrimSpace(draft.CanaryAutoInterval),
		CanaryAutoReviewer:  strings.TrimSpace(draft.CanaryAutoReviewer),
		Label:               strings.TrimSpace(draft.Label),
		Note:                strings.TrimSpace(draft.Note),
		ChangeRef:           strings.TrimSpace(draft.ChangeRef),
		Strategy:            strings.TrimSpace(draft.Strategy),
		CreatedAt:           time.Now().UTC(),
		NotBefore:           draft.NotBefore,
		RequiredApprovals:   draft.RequiredApprovals,
		Summary:             draft.Summary,
		Config:              cloned,
	}
	if err := saveConfigProposalRecordWithStore(store, record); err != nil {
		return "", err
	}
	return id, nil
}

func configProposalDraftFromArgs(action, strategy, proposer, environment, promotedFrom, sourceConfigHash string, canaryServices, canaryRoutes, canaryHeaders []string, canaryPercent int, canarySteps []int, canaryMinRequests int, canaryMaxErrorRate float64, canaryMaxP95Latency string, canaryAutoReconcile bool, canaryAutoInterval, canaryAutoReviewer, label, note, changeRef string, notBefore time.Time, requiredApprovals int, summary map[string]interface{}, cfg *config.Config) configProposalDraft {
	return configProposalDraft{
		Action:              action,
		Strategy:            strategy,
		Proposer:            proposer,
		Environment:         environment,
		PromotedFrom:        promotedFrom,
		SourceConfigHash:    sourceConfigHash,
		CanaryServices:      canaryServices,
		CanaryRoutes:        canaryRoutes,
		CanaryHeaders:       canaryHeaders,
		CanaryPercent:       canaryPercent,
		CanarySteps:         canarySteps,
		CanaryMinRequests:   canaryMinRequests,
		CanaryMaxErrorRate:  canaryMaxErrorRate,
		CanaryMaxP95Latency: canaryMaxP95Latency,
		CanaryAutoReconcile: canaryAutoReconcile,
		CanaryAutoInterval:  canaryAutoInterval,
		CanaryAutoReviewer:  canaryAutoReviewer,
		Label:               label,
		Note:                note,
		ChangeRef:           changeRef,
		NotBefore:           notBefore,
		RequiredApprovals:   requiredApprovals,
		Summary:             summary,
		Config:              cfg,
	}
}

func saveConfigProposalRecord(record *configProposalRecord) error {
	return saveConfigProposalRecordWithStore(defaultManagementAdminStore(), record)
}

func (api *ManagementAPI) saveConfigProposalRecord(record *configProposalRecord) error {
	return saveConfigProposalRecordWithStore(api.effectiveAdminStore(), record)
}

func saveConfigProposalRecordWithStore(store AdminStore, record *configProposalRecord) error {
	if record == nil {
		return fmt.Errorf("proposal not available")
	}
	store = adminStoreOrDefault(store)
	_, err := store.WriteJSONRecord(AdminCollectionProposals, record.ID, record)
	return err
}

func listConfigProposals() ([]map[string]interface{}, error) {
	return listConfigProposalsWithStore(defaultManagementAdminStore())
}

func (api *ManagementAPI) listConfigProposals() ([]map[string]interface{}, error) {
	return listConfigProposalsWithStore(api.effectiveAdminStore())
}

func listConfigProposalsWithStore(store AdminStore) ([]map[string]interface{}, error) {
	records, err := listAdminJSONRecordValues[configProposalRecord](store, AdminCollectionProposals)
	if err != nil {
		return nil, err
	}
	proposals := make([]map[string]interface{}, 0, len(records))
	for _, record := range records {
		serviceCount := 0
		routeCount := 0
		if record.Config != nil {
			for _, svcCfg := range record.Config.Services {
				serviceCount += len(svcCfg.Services)
				for _, svc := range svcCfg.Services {
					routeCount += len(svc.Routes)
				}
			}
		}
		proposals = append(proposals, map[string]interface{}{
			"id":                     record.ID,
			"action":                 record.Action,
			"status":                 record.Status,
			"created_by":             record.CreatedBy,
			"environment":            record.Environment,
			"promoted_from":          record.PromotedFrom,
			"canary_services":        record.CanaryServices,
			"canary_routes":          record.CanaryRoutes,
			"canary_headers":         record.CanaryHeaders,
			"canary_percent":         record.CanaryPercent,
			"canary_steps":           record.CanarySteps,
			"canary_min_requests":    record.CanaryMinRequests,
			"canary_max_error_rate":  record.CanaryMaxErrorRate,
			"canary_max_p95_latency": record.CanaryMaxP95Latency,
			"label":                  record.Label,
			"note":                   record.Note,
			"change_ref":             record.ChangeRef,
			"strategy":               record.Strategy,
			"created_at":             record.CreatedAt,
			"not_before":             record.NotBefore,
			"reviewed_at":            record.ReviewedAt,
			"applied_at":             record.AppliedAt,
			"reviewed_by":            record.ReviewedBy,
			"review_note":            record.ReviewNote,
			"expired_at":             record.ExpiredAt,
			"expiration_reason":      record.ExpirationReason,
			"summary":                record.Summary,
			"service_count":          serviceCount,
			"route_count":            routeCount,
			"revision_id":            record.RevisionID,
			"approval_count":         proposalApprovalCount(nil, &record),
			"required_approvals":     requiredProposalApprovers(nil, &record),
		})
	}
	sort.SliceStable(proposals, func(i, j int) bool {
		return fmt.Sprint(proposals[i]["id"]) > fmt.Sprint(proposals[j]["id"])
	})
	return proposals, nil
}

func loadConfigProposal(id string) (*configProposalRecord, error) {
	return loadConfigProposalWithStore(defaultManagementAdminStore(), id)
}

func (api *ManagementAPI) loadConfigProposal(id string) (*configProposalRecord, error) {
	return loadConfigProposalWithStore(api.effectiveAdminStore(), id)
}

func loadConfigProposalWithStore(store AdminStore, id string) (*configProposalRecord, error) {
	record, err := readAdminJSONRecordValue[configProposalRecord](store, AdminCollectionProposals, id)
	if err != nil {
		if isAdminRecordNotFound(err) {
			return nil, coreerrors.New(coreerrors.CodeProposalNotFound, "Proposal not found")
		}
		return nil, err
	}
	return record, nil
}
