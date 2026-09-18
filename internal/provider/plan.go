package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	basev0 "github.com/codefly-dev/core/generated/go/codefly/base/v0"
	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/canonical"
	"github.com/codefly-dev/core/provider/configuration"
	"github.com/codefly-dev/core/provider/sdk"
)

func (s *Server) Plan(_ context.Context, request *providerv0.PlanRequest) (*providerv0.PlanResponse, error) {
	desired := request.GetDesired()
	binding := desired.GetBinding()
	if binding == nil {
		binding = request.GetContext().GetBinding()
	}
	in, err := parseInputs(desired.GetInput())
	if err != nil {
		return &providerv0.PlanResponse{Diagnostics: []*basev0.FailureDiagnostic{
			diag(basev0.FailureDiagnostic_ERROR, DiagInvalidInput, err.Error()),
		}}, nil
	}
	if diagnostics := validateInputs(in); hasError(diagnostics) {
		return &providerv0.PlanResponse{Diagnostics: diagnostics}, nil
	}

	project, blocker, diagnostic := selectProject(in, request.GetObservation(), request.GetContext().GetAccountIdentity())
	if blocker != nil {
		plan, err := s.assemblePlan(request, binding, []*providerv0.PlanAction{blocker})
		if err != nil {
			return nil, err
		}
		return &providerv0.PlanResponse{Plan: plan, Diagnostics: []*basev0.FailureDiagnostic{diagnostic}}, nil
	}

	var actions []*providerv0.PlanAction
	var diagnostics []*basev0.FailureDiagnostic
	if in.PrivacyCommandID != "" && !privacyCompleted(request.GetState(), privacyFingerprint(in)) {
		action, diagnostic, err := s.planPrivacy(request, in)
		if err != nil {
			return nil, err
		}
		actions = append(actions, action)
		if diagnostic != nil {
			diagnostics = append(diagnostics, diagnostic)
		}
	}

	output, outputDiagnostics, err := s.planOutput(in, project, request.GetOutputTarget(), desired.GetCredentialReferences())
	if err != nil {
		return nil, err
	}
	if output != nil {
		actions = append(actions, output)
	}
	diagnostics = append(diagnostics, outputDiagnostics...)

	plan, err := s.assemblePlan(request, binding, actions)
	if err != nil {
		return nil, err
	}
	return &providerv0.PlanResponse{Plan: plan, Diagnostics: diagnostics}, nil
}

func selectProject(in inputs, observation *providerv0.MaterialObservation, accountID string) (observedProject, *providerv0.PlanAction, *basev0.FailureDiagnostic) {
	projects := observedProjects(observation)
	block := func(id, code, message string) (observedProject, *providerv0.PlanAction, *basev0.FailureDiagnostic) {
		action, _ := sdk.NewBlockedAction(id, 0, resourceProject)
		action.Ownership = providerv0.Ownership_OWNERSHIP_OBSERVED
		action.Summary = message
		return observedProject{}, action, diag(basev0.FailureDiagnostic_ERROR, code, message)
	}
	switch {
	case len(projects) == 0 && !observation.GetComplete():
		return block("project-unknown", DiagOutcomeUnknown, "the exact PostHog project could not be confirmed from an incomplete observation")
	case len(projects) == 0:
		return block("project-missing", DiagNotFound, "the exact PostHog project was not observed")
	case len(projects) > 1:
		return block("project-ambiguous", DiagProjectAmbiguous, "the observation contains multiple PostHog projects; exact project selection is ambiguous")
	}
	project := projects[0]
	if project.ID != in.ProjectID {
		_, action, diagnostic := block("project-mismatch", DiagProjectMismatch, "the observed PostHog project does not match project_id")
		action.RemoteIdentity = remoteIdentity(accountID, resourceProject, project.ID)
		return observedProject{}, action, diagnostic
	}
	if project.Key != in.ProjectKey {
		_, action, diagnostic := block("capture-key-mismatch", DiagCaptureKeyMismatch, "the observed PostHog capture key does not match project_key")
		action.RemoteIdentity = remoteIdentity(accountID, resourceProject, project.ID)
		return observedProject{}, action, diagnostic
	}
	return project, nil, nil
}

func (s *Server) planPrivacy(request *providerv0.PlanRequest, in inputs) (*providerv0.PlanAction, *basev0.FailureDiagnostic, error) {
	approved, err := s.privacyApproved(request.GetPolicyInput())
	if err != nil {
		return nil, nil, err
	}
	if !approved {
		action, err := sdk.NewBlockedAction("privacy-approval-required", 0, resourcePrivacy)
		if err != nil {
			return nil, nil, err
		}
		action.Ownership = providerv0.Ownership_OWNERSHIP_OBSERVED
		action.Summary = "privacy deletion requires explicit host approval for management authority"
		return action, diag(basev0.FailureDiagnostic_ERROR, DiagPrivacyApproval,
			"privacy deletion requires an explicit privacy.suppress approval bound to the management credential"), nil
	}
	fingerprint := privacyFingerprint(in)
	action, err := sdk.NewCreateAction("privacy-delete", 0, resourcePrivacy, in.ProjectID)
	if err != nil {
		return nil, nil, err
	}
	action.Ownership = providerv0.Ownership_OWNERSHIP_OWNED
	action.Preconditions = []*providerv0.ActionPrecondition{{Name: fieldPrivacyFingerprint, Expected: publicStringValue(fingerprint)}}
	action.Summary = "submit the approved PostHog person, event, and session-recording deletion"
	return action, nil, nil
}

func (s *Server) privacyApproved(input *providerv0.PolicyApprovalInput) (bool, error) {
	descriptor, err := s.descriptor("privacy.bulk-delete")
	if err != nil {
		return false, err
	}
	responseDigest, err := s.responsePolicyDigest(descriptor.ResponseSchema)
	if err != nil {
		return false, err
	}
	return input.GetPrincipalId() != "" && input.GetPermission() == "privacy.suppress" &&
		input.GetConcreteResource() != "" && input.GetCredentialPurpose() == providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_MANAGEMENT &&
		input.GetResponsePolicyDigest() == responseDigest && input.GetApprovalId() != "", nil
}

func (s *Server) planOutput(in inputs, project observedProject, target *providerv0.OutputTarget, references []*providerv0.OpaqueReference) (*providerv0.PlanAction, []*basev0.FailureDiagnostic, error) {
	if target.GetContract() != configuration.ProductAnalyticsContract || target.GetTargetGeneration() == 0 {
		return nil, nil, nil
	}
	runtime, ambiguous := uniqueReference(references, providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_RUNTIME)
	if ambiguous {
		action, err := sdk.NewBlockedAction("runtime-key-ambiguous", 0, resourceProject)
		if err != nil {
			return nil, nil, err
		}
		action.Ownership = providerv0.Ownership_OWNERSHIP_OBSERVED
		action.Summary = "multiple runtime capture references are ambiguous"
		return action, []*basev0.FailureDiagnostic{diag(basev0.FailureDiagnostic_ERROR, DiagRuntimeKeyMismatch,
			"exactly one runtime capture credential reference is required")}, nil
	}
	if runtime == nil || runtime.GetSafeFingerprint() != captureKeyFingerprint(project.Key) {
		action, err := sdk.NewBlockedAction("runtime-key-mismatch", 0, resourceProject)
		if err != nil {
			return nil, nil, err
		}
		action.Ownership = providerv0.Ownership_OWNERSHIP_OBSERVED
		action.Summary = "the runtime capture reference does not attest the observed project key"
		return action, []*basev0.FailureDiagnostic{diag(basev0.FailureDiagnostic_ERROR, DiagRuntimeKeyMismatch,
			"the server runtime reference must carry the observed project key fingerprint")}, nil
	}

	proposal := &providerv0.OutputProposal{
		Contract: target.GetContract(), TargetGeneration: target.GetTargetGeneration(),
		Values: map[string]*providerv0.OutputValue{
			"PRODUCT_ANALYTICS_MODE":                   publicOutput("posthog"),
			"PRODUCT_ANALYTICS_PROJECT_ID":             publicOutput(project.ID),
			"PRODUCT_ANALYTICS_ENVIRONMENT":            publicOutput(in.Environment),
			"PRODUCT_ANALYTICS_BROWSER_CAPTURE_ORIGIN": publicOutput(in.CaptureOrigin.Raw),
			"PRODUCT_ANALYTICS_BROWSER_CAPTURE_KEY":    publicOutput(project.Key),
			"PRODUCT_ANALYTICS_SERVER_CAPTURE_ORIGIN":  publicOutput(in.CaptureOrigin.Raw),
			"PRODUCT_ANALYTICS_SERVER_CAPTURE_KEY":     referenceOutput(runtime),
		},
	}
	action, err := sdk.NewProjectOutputAction("product-analytics-project", 0, proposal)
	if err != nil {
		return nil, nil, err
	}
	if target.GetCurrentGeneration() == target.GetTargetGeneration() && target.GetCurrentDigest() == action.GetOutput().GetDigest() {
		return nil, nil, nil
	}
	action.Summary = "project browser and server capture configuration for product analytics and session replay"
	var diagnostics []*basev0.FailureDiagnostic
	if !project.SessionReplayEnabled {
		diagnostics = append(diagnostics, diag(basev0.FailureDiagnostic_WARNING, DiagSessionReplayDisabled,
			"PostHog session replay is disabled for the selected project"))
	}
	return action, diagnostics, nil
}

func uniqueReference(references []*providerv0.OpaqueReference, purpose providerv0.CredentialPurpose) (*providerv0.OpaqueReference, bool) {
	var selected *providerv0.OpaqueReference
	for _, reference := range references {
		if reference.GetPurpose() != purpose {
			continue
		}
		if selected != nil {
			return nil, true
		}
		selected = reference
	}
	return selected, false
}

func publicOutput(value string) *providerv0.OutputValue {
	return &providerv0.OutputValue{Kind: &providerv0.OutputValue_PublicValue{PublicValue: publicStringValue(value)}}
}

func referenceOutput(reference *providerv0.OpaqueReference) *providerv0.OutputValue {
	return &providerv0.OutputValue{Kind: &providerv0.OutputValue_OpaqueReference{OpaqueReference: reference}}
}

func captureKeyFingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func privacyFingerprint(in inputs) string {
	sum := sha256.Sum256([]byte(in.ProjectID + "\x00" + in.PrivacyCommandID + "\x00" + in.PrivacyDistinctID))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func privacyCompleted(state *providerv0.ProviderState, fingerprint string) bool {
	return state.GetV1().GetProviderOwnedFields()[fieldPrivacyFingerprint].GetStringValue() == fingerprint
}

func (s *Server) assemblePlan(request *providerv0.PlanRequest, binding *providerv0.BindingAddress, actions []*providerv0.PlanAction) (*providerv0.OrderedPlan, error) {
	for index, action := range actions {
		action.Position = uint32(index)
	}
	plan := &providerv0.OrderedPlan{
		PlanId:         fmt.Sprintf("plan-%s-%s-%s-%d", binding.GetWorkspaceId(), binding.GetEnvironmentId(), binding.GetBindingId(), request.GetStateGeneration().GetGeneration()),
		ArtifactDigest: s.artifactDigest, ManifestDigest: s.manifestDigest, CatalogDigest: s.catalogDigest, Actions: actions,
	}
	var err error
	if request.GetDesired() != nil {
		plan.DesiredDigest, err = canonical.BindingDesiredStateDigest(request.GetDesired())
		if err != nil {
			return nil, err
		}
	}
	if request.GetObservation() != nil {
		plan.ObservationDigest, err = canonical.MaterialObservationDigest(request.GetObservation())
		if err != nil {
			return nil, err
		}
	}
	if request.GetOutputTarget() != nil {
		plan.OutputTargetDigest, err = canonical.OutputTargetDigest(request.GetOutputTarget())
		if err != nil {
			return nil, err
		}
	}
	if request.GetStateGeneration() != nil {
		plan.StateGenerationDigest, err = canonical.StateGenerationDigest(request.GetStateGeneration())
		if err != nil {
			return nil, err
		}
	}
	if request.GetPolicyInput() != nil {
		plan.PolicyInputDigest, err = canonical.PolicyApprovalInputDigest(request.GetPolicyInput())
		if err != nil {
			return nil, err
		}
	}
	return sdk.Plan(plan)
}
