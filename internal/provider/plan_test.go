package provider

import (
	"strings"
	"testing"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/configuration"
	providerstate "github.com/codefly-dev/core/provider/state"
	"google.golang.org/protobuf/proto"
)

func TestPlanProjectsExactProductAnalyticsContractAndConverges(t *testing.T) {
	server := fakeServer(t, newFakeHost(t, true))
	request := validPlanRequest()
	first, err := server.Plan(t.Context(), request)
	if err != nil {
		t.Fatalf("first plan: %v", err)
	}
	repeated, err := server.Plan(t.Context(), request)
	if err != nil {
		t.Fatalf("repeated plan: %v", err)
	}
	if !proto.Equal(first, repeated) {
		t.Fatal("identical inputs produced a non-deterministic plan")
	}
	if len(first.GetPlan().GetActions()) != 1 || first.GetPlan().GetActions()[0].GetType() != providerv0.ActionType_ACTION_TYPE_PROJECT_OUTPUT {
		t.Fatalf("unexpected actions: %v", first.GetPlan().GetActions())
	}
	proposal := first.GetPlan().GetActions()[0].GetOutput()
	if proposal.GetContract() != configuration.ProductAnalyticsContract {
		t.Fatalf("contract = %q", proposal.GetContract())
	}
	expected := []string{
		"PRODUCT_ANALYTICS_MODE", "PRODUCT_ANALYTICS_PROJECT_ID", "PRODUCT_ANALYTICS_ENVIRONMENT",
		"PRODUCT_ANALYTICS_BROWSER_CAPTURE_ORIGIN", "PRODUCT_ANALYTICS_BROWSER_CAPTURE_KEY",
		"PRODUCT_ANALYTICS_SERVER_CAPTURE_ORIGIN", "PRODUCT_ANALYTICS_SERVER_CAPTURE_KEY",
	}
	if len(proposal.GetValues()) != len(expected) {
		t.Fatalf("projection keys = %v", proposal.GetValues())
	}
	for _, key := range expected {
		if proposal.GetValues()[key] == nil {
			t.Fatalf("projection lacks %s", key)
		}
	}
	for key := range proposal.GetValues() {
		for _, forbidden := range []string{"FLAG", "ERROR", "SENTRY", "APM", "OTEL", "TRACE", "MANAGEMENT", "PERSONAL"} {
			if strings.Contains(key, forbidden) {
				t.Fatalf("projection contains forbidden capability key %s", key)
			}
		}
	}
	serverReference := proposal.GetValues()["PRODUCT_ANALYTICS_SERVER_CAPTURE_KEY"].GetOpaqueReference()
	if serverReference.GetPurpose() != providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_RUNTIME {
		t.Fatalf("server capture purpose = %s", serverReference.GetPurpose())
	}
	if proposal.GetValues()["PRODUCT_ANALYTICS_BROWSER_CAPTURE_KEY"].GetPublicValue().GetStringValue() != testProjectKey {
		t.Fatal("browser capture key is not the observed public project key")
	}
	if err := validateProjectedContract(proposal); err != nil {
		t.Fatalf("product-analytics@1 validation: %v", err)
	}

	secondRequest := proto.Clone(request).(*providerv0.PlanRequest)
	secondRequest.OutputTarget.CurrentGeneration = proposal.GetTargetGeneration()
	secondRequest.OutputTarget.CurrentDigest = proposal.GetDigest()
	second, err := server.Plan(t.Context(), secondRequest)
	if err != nil {
		t.Fatalf("second plan: %v", err)
	}
	if len(second.GetPlan().GetActions()) != 0 {
		t.Fatalf("converged second plan is not empty: %v", second.GetPlan().GetActions())
	}
}

func TestPlanSeparatesBrowserServerAndManagementCredentials(t *testing.T) {
	server := fakeServer(t, newFakeHost(t, true))
	request := validPlanRequest()
	management := &providerv0.OpaqueReference{
		Reference: "secret://posthog/management", Purpose: providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_MANAGEMENT,
		SafeFingerprint: captureKeyFingerprint(testManagementKey),
	}
	request.Desired.CredentialReferences = append(request.Desired.CredentialReferences, management)
	response, err := server.Plan(t.Context(), request)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	encoded := response.String()
	if strings.Contains(encoded, management.GetReference()) || strings.Contains(encoded, testManagementKey) {
		t.Fatal("management authority reached the output plan")
	}
	proposal := response.GetPlan().GetActions()[0].GetOutput()
	for _, value := range proposal.GetValues() {
		if value.GetOpaqueReference().GetPurpose() == providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_MANAGEMENT {
			t.Fatal("management reference reached ordinary runtime configuration")
		}
	}
}

func TestPlanBlocksProjectSelectionAmbiguityAndDrift(t *testing.T) {
	server := fakeServer(t, newFakeHost(t, true))
	for name, mutate := range map[string]func(*providerv0.PlanRequest){
		"project drift": func(request *providerv0.PlanRequest) {
			request.Observation.Resources[0].Identity.RemoteId = "999"
		},
		"key drift": func(request *providerv0.PlanRequest) {
			request.Observation.Resources[0].ProviderOwnedFields[fieldProjectKey] = publicStringValue("phc_different_project_key")
		},
		"ambiguity": func(request *providerv0.PlanRequest) {
			request.Observation.Resources = append(request.Observation.Resources,
				projectResource(observedProject{ID: "456", Key: "phc_another_project_key"}, "org-id"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			request := validPlanRequest()
			request.OutputTarget = nil
			mutate(request)
			response, err := server.Plan(t.Context(), request)
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			if len(response.GetPlan().GetActions()) != 1 || response.GetPlan().GetActions()[0].GetType() != providerv0.ActionType_ACTION_TYPE_BLOCKED {
				t.Fatalf("unsafe project selection was not blocked: %v", response.GetPlan().GetActions())
			}
		})
	}
}

func TestPlanRequiresOneRuntimeReferenceForTheObservedKey(t *testing.T) {
	server := fakeServer(t, newFakeHost(t, true))
	for name, mutate := range map[string]func(*providerv0.PlanRequest){
		"missing": func(request *providerv0.PlanRequest) {
			request.Desired.CredentialReferences = nil
		},
		"wrong fingerprint": func(request *providerv0.PlanRequest) {
			request.Desired.CredentialReferences[0].SafeFingerprint = captureKeyFingerprint("phc_other_project_key")
		},
		"ambiguous": func(request *providerv0.PlanRequest) {
			request.Desired.CredentialReferences = append(request.Desired.CredentialReferences,
				proto.Clone(request.Desired.CredentialReferences[0]).(*providerv0.OpaqueReference))
		},
	} {
		t.Run(name, func(t *testing.T) {
			request := validPlanRequest()
			mutate(request)
			response, err := server.Plan(t.Context(), request)
			if err != nil {
				t.Fatalf("plan: %v", err)
			}
			if len(response.GetPlan().GetActions()) != 1 || response.GetPlan().GetActions()[0].GetType() != providerv0.ActionType_ACTION_TYPE_BLOCKED {
				t.Fatalf("runtime credential mismatch was not blocked: %v", response.GetPlan().GetActions())
			}
		})
	}
}

func validPlanRequest() *providerv0.PlanRequest {
	input := validInput()
	project := observedProject{
		ID: "123", Key: testProjectKey, Name: "Product", UUID: "5ef8c909-d925-4b55-9fd9-9d2748d9cf90",
		Organization: "org-id", SessionReplayEnabled: true,
	}
	return &providerv0.PlanRequest{
		Context: &providerv0.OfflineProviderContext{
			Binding: testBinding(), Mode: providerv0.HostMode_HOST_MODE_PRODUCTION, Input: input, AccountIdentity: "org-id",
		},
		Desired: &providerv0.BindingDesiredState{
			Binding: testBinding(), DeletionPolicy: "retain", Input: input,
			CredentialReferences: []*providerv0.OpaqueReference{{
				Reference: "capture://posthog/runtime", Purpose: providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_RUNTIME,
				SafeFingerprint: captureKeyFingerprint(testProjectKey),
			}},
		},
		Observation: &providerv0.MaterialObservation{
			AccountIdentity: "org-id", Mode: providerv0.HostMode_HOST_MODE_PRODUCTION, Complete: true,
			Resources: []*providerv0.MaterialResourceObservation{projectResource(project, "org-id")},
		},
		OutputTarget:    &providerv0.OutputTarget{Contract: configuration.ProductAnalyticsContract, TargetGeneration: 1},
		StateGeneration: &providerv0.StateGeneration{SchemaVersion: 1, Generation: 1},
	}
}

func validateProjectedContract(proposal *providerv0.OutputProposal) error {
	provenance := map[configuration.Provenance]string{
		configuration.ProvenanceProvider: "codefly.dev/posthog", configuration.ProvenanceBinding: "posthog", configuration.ProvenanceArtifact: "sha256:artifact",
	}
	public := func(value string, valueType configuration.ValueType, purpose configuration.CredentialPurpose, consumer configuration.ConsumerClass, exposure configuration.BrowserExposure) configuration.Value {
		return configuration.Value{
			Type: valueType, String: value, Classification: configuration.ClassificationPublic, CredentialPurpose: purpose,
			Consumer: consumer, BrowserExposure: exposure, MutatedBy: configuration.MutatorProvider, Provenance: provenance,
		}
	}
	values := map[string]configuration.Value{
		"PRODUCT_ANALYTICS_MODE":                   public(proposal.GetValues()["PRODUCT_ANALYTICS_MODE"].GetPublicValue().GetStringValue(), configuration.ValueString, configuration.PurposeNone, configuration.ConsumerRuntime, configuration.BrowserDenied),
		"PRODUCT_ANALYTICS_PROJECT_ID":             public(proposal.GetValues()["PRODUCT_ANALYTICS_PROJECT_ID"].GetPublicValue().GetStringValue(), configuration.ValueString, configuration.PurposeNone, configuration.ConsumerRuntime, configuration.BrowserDenied),
		"PRODUCT_ANALYTICS_ENVIRONMENT":            public(proposal.GetValues()["PRODUCT_ANALYTICS_ENVIRONMENT"].GetPublicValue().GetStringValue(), configuration.ValueString, configuration.PurposeNone, configuration.ConsumerRuntime, configuration.BrowserDenied),
		"PRODUCT_ANALYTICS_BROWSER_CAPTURE_ORIGIN": public(proposal.GetValues()["PRODUCT_ANALYTICS_BROWSER_CAPTURE_ORIGIN"].GetPublicValue().GetStringValue(), configuration.ValueOrigin, configuration.PurposeNone, configuration.ConsumerBrowser, configuration.BrowserAllowed),
		"PRODUCT_ANALYTICS_BROWSER_CAPTURE_KEY":    public(proposal.GetValues()["PRODUCT_ANALYTICS_BROWSER_CAPTURE_KEY"].GetPublicValue().GetStringValue(), configuration.ValueString, configuration.PurposeRuntime, configuration.ConsumerBrowser, configuration.BrowserAllowed),
		"PRODUCT_ANALYTICS_SERVER_CAPTURE_ORIGIN":  public(proposal.GetValues()["PRODUCT_ANALYTICS_SERVER_CAPTURE_ORIGIN"].GetPublicValue().GetStringValue(), configuration.ValueOrigin, configuration.PurposeNone, configuration.ConsumerRuntime, configuration.BrowserDenied),
		"PRODUCT_ANALYTICS_SERVER_CAPTURE_KEY": {
			Type: configuration.ValueOpaqueReference, OpaqueReference: proposal.GetValues()["PRODUCT_ANALYTICS_SERVER_CAPTURE_KEY"].GetOpaqueReference().GetReference(),
			Classification: configuration.ClassificationSecret, CredentialPurpose: configuration.PurposeRuntime, Consumer: configuration.ConsumerRuntime,
			BrowserExposure: configuration.BrowserDenied, MutatedBy: configuration.MutatorProvider, Provenance: provenance,
		},
	}
	return configuration.NewRegistry().Validate(configuration.ProductAnalyticsContract, values)
}

func completedPrivacyState(request *providerv0.PlanRequest, fingerprint string) *providerv0.ProviderState {
	return providerstate.WrapV1(&providerv0.ProviderStateV1{
		StateSchemaVersion: 1, Binding: request.GetDesired().GetBinding(), ProviderId: "codefly.dev/posthog", ProviderVersion: "0.1.0",
		ManifestSchemaVersion: "codefly.provider-manifest/v0", ManifestDigest: "sha256:" + strings.Repeat("a", 64),
		ArtifactDigest: "sha256:" + strings.Repeat("b", 64), Ownership: providerv0.Ownership_OWNERSHIP_OBSERVED,
		ProviderOwnedFields: map[string]*providerv0.PublicValue{fieldPrivacyFingerprint: publicStringValue(fingerprint)},
	})
}
