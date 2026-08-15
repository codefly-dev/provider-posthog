package provider

import (
	"context"
	"fmt"

	basev0 "github.com/codefly-dev/core/generated/go/codefly/base/v0"
	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/canonical"
	"github.com/codefly-dev/core/provider/configuration"
	providerstate "github.com/codefly-dev/core/provider/state"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	manifestStateSchemaVersion = 1
	fieldPrivacyFingerprint    = "privacy_intent_fingerprint"
)

func (s *Server) ApplyAction(ctx context.Context, request *providerv0.ApplyActionRequest) (*providerv0.ApplyActionResponse, error) {
	if s.host == nil {
		return nil, status.Error(codes.FailedPrecondition, "provider host callback channel is not attached")
	}
	if err := s.validateApply(request); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	switch request.GetAction().GetType() {
	case providerv0.ActionType_ACTION_TYPE_PROJECT_OUTPUT:
		return s.applyProjectOutput(ctx, request)
	case providerv0.ActionType_ACTION_TYPE_CREATE:
		if request.GetAction().GetResourceType() != resourcePrivacy {
			return nil, status.Error(codes.FailedPrecondition, "create is admitted only for privacy deletion")
		}
		return s.applyPrivacy(ctx, request)
	case providerv0.ActionType_ACTION_TYPE_NO_OP:
		return s.finalize(s.receipt(request, nil, nil), s.unchangedState(request))
	default:
		return nil, status.Errorf(codes.FailedPrecondition, "action type %s is not applicable", request.GetAction().GetType())
	}
}

func (s *Server) validateApply(request *providerv0.ApplyActionRequest) error {
	action := request.GetAction()
	plan := request.GetPlan()
	if action == nil || plan == nil {
		return fmt.Errorf("apply requires an action and bound plan")
	}
	if plan.GetArtifactDigest() != s.artifactDigest || plan.GetManifestDigest() != s.manifestDigest || plan.GetCatalogDigest() != s.catalogDigest {
		return fmt.Errorf("bound plan provider identity does not match this artifact")
	}
	bound, err := canonical.BindOrderedPlanDigest(plan)
	if err != nil || !proto.Equal(bound, plan) {
		return fmt.Errorf("plan digest is invalid")
	}
	for _, candidate := range plan.GetActions() {
		if proto.Equal(candidate, action) {
			return nil
		}
	}
	return fmt.Errorf("action is not part of the bound plan")
}

func (s *Server) applyProjectOutput(ctx context.Context, request *providerv0.ApplyActionRequest) (*providerv0.ApplyActionResponse, error) {
	proposal := request.GetAction().GetOutput()
	if proposal.GetContract() != configuration.ProductAnalyticsContract {
		return nil, status.Error(codes.FailedPrecondition, "project output contract is not admitted")
	}
	response, err := s.host.ProposeOutput(ctx, &providerv0.ProposeOutputRequest{
		Operation: request.GetContext().GetOperation(), Proposal: proposal,
	})
	if err != nil {
		return nil, err
	}
	if !response.GetDurable() || response.GetGeneration() != proposal.GetTargetGeneration() || response.GetDigest() != proposal.GetDigest() {
		return nil, status.Error(codes.FailedPrecondition, "host did not durably commit the exact output projection")
	}
	state := s.baseState(request)
	state.GetV1().OutputContract = proposal.GetContract()
	state.GetV1().OutputGeneration = response.GetGeneration()
	state.GetV1().OutputDigest = response.GetDigest()
	return s.finalize(s.receipt(request, nil, nil), state)
}

func (s *Server) applyPrivacy(ctx context.Context, request *providerv0.ApplyActionRequest) (*providerv0.ApplyActionResponse, error) {
	pctx := request.GetContext()
	in, err := parseInputs(pctx.GetOffline().GetInput())
	if err != nil || hasError(validateInputs(in)) || in.PrivacyCommandID == "" {
		return nil, status.Error(codes.InvalidArgument, DiagInvalidInput+": privacy input is invalid")
	}
	fingerprint := privacyFingerprint(in)
	if request.GetAction().GetProspectiveRemoteId() != in.ProjectID || !privacyPreconditionMatches(request.GetAction(), fingerprint) || request.GetPlan().GetPolicyInputDigest() == "" {
		return nil, status.Error(codes.FailedPrecondition, DiagPrivacyApproval+": privacy action is not bound to the approved intent")
	}
	if prior := request.GetPriorCheckpoint(); prior.GetDelivery() == providerv0.DeliveryState_DELIVERY_STATE_SENT_OUTCOME_UNKNOWN || prior.GetDelivery() == providerv0.DeliveryState_DELIVERY_STATE_RESPONSE_RECEIVED {
		diagnostic := diag(basev0.FailureDiagnostic_ERROR, DiagOutcomeUnknown,
			"a prior privacy deletion attempt may have completed; refusing to submit the deletion twice")
		receipt := s.receipt(request, nil, []*basev0.FailureDiagnostic{diagnostic})
		receipt.Delivery = prior.GetDelivery()
		receipt.Certainty = providerv0.OutcomeCertainty_OUTCOME_CERTAINTY_UNCERTAIN
		return s.finalize(receipt, s.unchangedState(request))
	}
	origin, err := admittedOrigin(pctx, originRuleManagement, in.ManagementOrigin.Raw)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	idempotencyKey := "posthog-privacy-" + fingerprint[len("sha256:"):]
	if err := s.recordCheckpoint(ctx, &providerv0.ActionCheckpoint{
		CheckpointId: "checkpoint-" + pctx.GetOperation().GetOperationId() + "-" + request.GetAction().GetActionId(),
		Operation:    pctx.GetOperation(), Delivery: providerv0.DeliveryState_DELIVERY_STATE_NOT_SENT,
		IdempotencyKey:      idempotencyKey,
		ProspectiveRemoteId: request.GetAction().GetProspectiveRemoteId(),
	}); err != nil {
		return nil, err
	}
	planned, err := s.plannedRequest("privacy.bulk-delete", origin,
		map[string]*providerv0.PublicValue{"project_id": publicStringValue(in.ProjectID)},
		map[string]*providerv0.PublicValue{
			"distinct_ids": publicStringList(in.PrivacyDistinctID), "delete_events": publicBoolValue(true),
			"delete_recordings": publicBoolValue(true), "keep_person": publicBoolValue(false),
		}, idempotencyKey)
	if err != nil {
		return nil, err
	}
	response, err := s.execute(ctx, pctx, origin, planned, "apply-privacy-delete")
	if err != nil {
		return nil, err
	}
	if diagnostic := diagnoseResponse(response); diagnostic != nil {
		return s.finalize(s.receipt(request, response, []*basev0.FailureDiagnostic{diagnostic}), s.unchangedState(request))
	}
	fields, err := decodeFiltered(response)
	if err != nil {
		return nil, err
	}
	state := s.baseState(request)
	if state.GetV1().ProviderOwnedFields == nil {
		state.GetV1().ProviderOwnedFields = map[string]*providerv0.PublicValue{}
	}
	state.GetV1().ProviderOwnedFields[fieldPrivacyFingerprint] = publicStringValue(fingerprint)
	return s.finalize(s.receiptWithFields(request, response, fields), state)
}

func privacyPreconditionMatches(action *providerv0.PlanAction, fingerprint string) bool {
	for _, precondition := range action.GetPreconditions() {
		if precondition.GetName() == fieldPrivacyFingerprint && precondition.GetExpected().GetStringValue() == fingerprint {
			return true
		}
	}
	return false
}

func (s *Server) receipt(request *providerv0.ApplyActionRequest, response *providerv0.ExecuteRequestResponse, diagnostics []*basev0.FailureDiagnostic) *providerv0.ActionReceipt {
	delivery := providerv0.DeliveryState_DELIVERY_STATE_NOT_SENT
	certainty := providerv0.OutcomeCertainty_OUTCOME_CERTAINTY_COMPLETE
	if response != nil {
		delivery = response.GetDelivery()
		certainty = response.GetCertainty()
	}
	operation := request.GetContext().GetOperation()
	return &providerv0.ActionReceipt{
		ReceiptId: "receipt-" + operation.GetOperationId() + "-" + request.GetAction().GetActionId(),
		Operation: operation, Action: request.GetAction(), Delivery: delivery, Certainty: certainty,
		ArtifactDigest: s.artifactDigest, Diagnostics: diagnostics,
	}
}

func (s *Server) receiptWithFields(request *providerv0.ApplyActionRequest, response *providerv0.ExecuteRequestResponse, fields filteredResponse) *providerv0.ActionReceipt {
	receipt := s.receipt(request, response, nil)
	receipt.SafeResult = map[string]*providerv0.PublicValue(fields)
	return receipt
}

func (s *Server) baseState(request *providerv0.ApplyActionRequest) *providerv0.ProviderState {
	var fields map[string]*providerv0.PublicValue
	if current := request.GetState().GetV1(); current != nil {
		fields = proto.Clone(current).(*providerv0.ProviderStateV1).GetProviderOwnedFields()
	}
	if fields == nil {
		fields = map[string]*providerv0.PublicValue{}
	}
	return providerstate.WrapV1(&providerv0.ProviderStateV1{
		StateSchemaVersion: manifestStateSchemaVersion, Generation: request.GetState().GetV1().GetGeneration() + 1,
		Binding: request.GetContext().GetOffline().GetBinding(), ProviderId: s.manifest.Agent.Publisher + "/" + s.manifest.Agent.Name,
		ProviderVersion: s.manifest.Agent.Version, ManifestSchemaVersion: s.manifest.SchemaVersion,
		ManifestDigest: s.manifestDigest, ArtifactDigest: s.artifactDigest, Ownership: providerv0.Ownership_OWNERSHIP_OBSERVED,
		PlanDigest: request.GetPlan().GetPlanDigest(), Operation: request.GetContext().GetOperation(), ProviderOwnedFields: fields,
	})
}

func (s *Server) unchangedState(request *providerv0.ApplyActionRequest) *providerv0.ProviderState {
	if request.GetState().GetV1() != nil {
		return request.GetState()
	}
	return s.baseState(request)
}

func (s *Server) finalize(receipt *providerv0.ActionReceipt, state *providerv0.ProviderState) (*providerv0.ApplyActionResponse, error) {
	if err := providerstate.ValidateVersioned(state, manifestStateSchemaVersion); err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: constructed provider state is invalid: %v", DiagValidation, err)
	}
	return &providerv0.ApplyActionResponse{Receipt: receipt, NextState: state}, nil
}
