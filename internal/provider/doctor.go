package provider

import (
	"context"

	basev0 "github.com/codefly-dev/core/generated/go/codefly/base/v0"
	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (s *Server) Doctor(ctx context.Context, request *providerv0.DoctorRequest) (*providerv0.DoctorResponse, error) {
	if s.host == nil {
		return nil, status.Error(codes.FailedPrecondition, "provider host callback channel is not attached")
	}
	pctx := request.GetContext()
	in, err := parseInputs(pctx.GetOffline().GetInput())
	if err != nil || hasError(validateInputs(in)) {
		return nil, status.Error(codes.InvalidArgument, DiagInvalidInput+": PostHog binding input is invalid")
	}
	origin, err := admittedOrigin(pctx, originRuleManagement, in.ManagementOrigin.Raw)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	if err := s.recordCheckpoint(ctx, &providerv0.ActionCheckpoint{
		CheckpointId: "checkpoint-" + pctx.GetOperation().GetOperationId() + "-doctor",
		Operation:    pctx.GetOperation(), Delivery: providerv0.DeliveryState_DELIVERY_STATE_NOT_SENT,
	}); err != nil {
		return nil, err
	}
	planned, err := s.plannedRequest("project.retrieve", origin,
		map[string]*providerv0.PublicValue{"project_id": publicStringValue(in.ProjectID)}, nil)
	if err != nil {
		return nil, err
	}
	response, err := s.execute(ctx, pctx, origin, planned, "doctor-project")
	if err != nil {
		return nil, err
	}
	if diagnostic := diagnoseResponse(response); diagnostic != nil {
		return &providerv0.DoctorResponse{Healthy: false, Diagnostics: []*basev0.FailureDiagnostic{diagnostic}}, nil
	}
	fields, err := decodeFiltered(response)
	if err != nil {
		return nil, err
	}
	if fields.string("$.id") != in.ProjectID && fields.string("$.project_id") != in.ProjectID {
		return &providerv0.DoctorResponse{Healthy: false, Diagnostics: []*basev0.FailureDiagnostic{
			diag(basev0.FailureDiagnostic_ERROR, DiagProjectMismatch, "PostHog returned a different project identity"),
		}}, nil
	}
	if fields.string("$.api_token") != in.ProjectKey {
		return &providerv0.DoctorResponse{Healthy: false, Diagnostics: []*basev0.FailureDiagnostic{
			diag(basev0.FailureDiagnostic_ERROR, DiagCaptureKeyMismatch, "PostHog returned a different public capture key"),
		}}, nil
	}
	var diagnostics []*basev0.FailureDiagnostic
	if !fields.bool("$.session_recording_opt_in") {
		diagnostics = append(diagnostics, diag(basev0.FailureDiagnostic_WARNING, DiagSessionReplayDisabled,
			"PostHog session replay is disabled for the selected project"))
	}
	return &providerv0.DoctorResponse{Healthy: true, Diagnostics: diagnostics}, nil
}
