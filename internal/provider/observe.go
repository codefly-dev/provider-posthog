package provider

import (
	"context"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/sdk"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Server) Observe(ctx context.Context, request *providerv0.ObserveRequest) (*providerv0.ObserveResponse, error) {
	if s.host == nil {
		return nil, status.Error(codes.FailedPrecondition, "provider host callback channel is not attached")
	}
	pctx := request.GetContext()
	in, err := parseInputs(pctx.GetOffline().GetInput())
	if err != nil || hasError(validateInputs(in)) {
		return nil, status.Error(codes.InvalidArgument, DiagInvalidInput+": PostHog binding input is invalid")
	}
	management, err := admittedOrigin(pctx, originRuleManagement, in.ManagementOrigin.Raw)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	if _, err := admittedOrigin(pctx, originRuleCapture, in.CaptureOrigin.Raw); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	operation := pctx.GetOperation()
	if err := s.recordCheckpoint(ctx, &providerv0.ActionCheckpoint{
		CheckpointId: "checkpoint-" + operation.GetOperationId() + "-observe", Operation: operation,
		Delivery: providerv0.DeliveryState_DELIVERY_STATE_NOT_SENT,
	}); err != nil {
		return nil, err
	}
	planned, err := s.plannedRequest("project.retrieve", management,
		map[string]*providerv0.PublicValue{"project_id": publicStringValue(in.ProjectID)}, nil)
	if err != nil {
		return nil, err
	}
	response, err := s.execute(ctx, pctx, management, planned, "observe-project")
	if err != nil {
		return nil, err
	}
	if diagnostic := diagnoseResponse(response); diagnostic != nil {
		return nil, status.Error(codes.FailedPrecondition, diagnostic.GetCode()+": "+diagnostic.GetMessage())
	}
	fields, err := decodeFiltered(response)
	if err != nil {
		return nil, err
	}
	projectID := fields.string("$.id")
	if projectID == "" {
		projectID = fields.string("$.project_id")
	}
	projectKey := fields.string("$.api_token")
	if projectID == "" || projectKey == "" {
		return nil, status.Error(codes.FailedPrecondition, DiagSchemaDrift+": filtered PostHog project response lacks identity or capture key")
	}
	project := observedProject{
		ID: projectID, Key: projectKey, Name: fields.string("$.name"), UUID: fields.string("$.uuid"),
		Organization: fields.string("$.organization"), SessionReplayEnabled: fields.bool("$.session_recording_opt_in"),
	}
	accountID := project.Organization
	if accountID == "" {
		accountID = pctx.GetOffline().GetAccountIdentity()
	}
	return sdk.Observation(&providerv0.MaterialObservation{
		AccountIdentity: accountID, Mode: pctx.GetOffline().GetMode(), Complete: true,
		Resources: []*providerv0.MaterialResourceObservation{projectResource(project, accountID)},
	}, nil)
}
