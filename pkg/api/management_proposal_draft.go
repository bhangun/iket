package api

import (
	"net/http"

	"github.com/bhangun/iket/pkg/config"
)

func (api *ManagementAPI) managedConfigProposalDraftFromRequest(r *http.Request, action, strategy string, summary map[string]interface{}, cfg *config.Config) (configProposalDraft, proposalCanaryControls, error) {
	notBefore, err := proposalNotBeforeFromRequest(r)
	if err != nil {
		return configProposalDraft{}, proposalCanaryControls{}, err
	}
	if err := api.enforceProposalSchedule(action, notBefore); err != nil {
		return configProposalDraft{}, proposalCanaryControls{}, err
	}
	controls, err := proposalCanaryControlsFromRequest(r, nil)
	if err != nil {
		return configProposalDraft{}, proposalCanaryControls{}, err
	}
	label, note, changeRef := revisionMetadataFromRequest(r)
	draft := configProposalDraft{
		Action:            action,
		Strategy:          strategy,
		Proposer:          proposalProposerFromRequest(r),
		Environment:       proposalEnvironmentFromRequest(r),
		Label:             label,
		Note:              note,
		ChangeRef:         changeRef,
		NotBefore:         notBefore,
		RequiredApprovals: requiredProposalApprovers(api.gateway.GetConfig(), &configProposalRecord{Action: action}),
		Summary:           summary,
		Config:            cfg,
	}
	controls.applyToDraft(&draft)
	return draft, controls, nil
}
