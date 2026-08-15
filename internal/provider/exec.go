package provider

import (
	"context"
	"fmt"

	basev0 "github.com/codefly-dev/core/generated/go/codefly/base/v0"
	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
)

func (s *Server) recordCheckpoint(ctx context.Context, checkpoint *providerv0.ActionCheckpoint) error {
	response, err := s.host.RecordCheckpoint(ctx, &providerv0.RecordCheckpointRequest{Checkpoint: checkpoint})
	if err != nil {
		return err
	}
	if !response.GetDurable() {
		return fmt.Errorf("host did not durably record the pre-send checkpoint")
	}
	return nil
}

func (s *Server) execute(ctx context.Context, pctx *providerv0.ProviderContext, origin *providerv0.AdmittedOrigin, planned *providerv0.PlannedRequest, requestID string) (*providerv0.ExecuteRequestResponse, error) {
	handles, err := credentialHandles(pctx, planned.GetCredentialPurposes())
	if err != nil {
		return nil, err
	}
	return s.host.ExecuteRequest(ctx, &providerv0.ExecuteRequestRequest{
		Context: pctx, RequestId: requestID, Request: planned, Origin: origin, CredentialHandles: handles,
	})
}

func diagnoseResponse(response *providerv0.ExecuteRequestResponse) *basev0.FailureDiagnostic {
	switch response.GetDelivery() {
	case providerv0.DeliveryState_DELIVERY_STATE_RESPONSE_RECEIVED:
		statusCode := int(response.GetStatusCode())
		if statusCode >= 200 && statusCode < 300 {
			return nil
		}
		code := DiagValidation
		switch {
		case statusCode >= 300 && statusCode < 400:
			code = DiagRedirectDenied
		case statusCode == 401:
			code = DiagAuthentication
		case statusCode == 403:
			code = DiagPermission
		case statusCode == 404:
			code = DiagNotFound
		case statusCode == 429:
			code = DiagRateLimit
		}
		return diag(basev0.FailureDiagnostic_ERROR, code, fmt.Sprintf("PostHog responded with HTTP %d", statusCode))
	case providerv0.DeliveryState_DELIVERY_STATE_NOT_SENT:
		return diag(basev0.FailureDiagnostic_ERROR, DiagTimeoutBeforeSend, "the request was not sent to PostHog")
	case providerv0.DeliveryState_DELIVERY_STATE_SENT_OUTCOME_UNKNOWN:
		return diag(basev0.FailureDiagnostic_WARNING, DiagOutcomeUnknown, "the request reached PostHog but its outcome is unknown")
	default:
		return diag(basev0.FailureDiagnostic_ERROR, DiagValidation, "the broker returned an unknown delivery state")
	}
}
