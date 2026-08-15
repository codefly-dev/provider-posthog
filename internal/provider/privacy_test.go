package provider

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
)

const (
	testPrivacyCommand = "8f733589-9210-4b8e-8a07-4afc6f4908f3"
	testDistinctID     = "a85e38e6-631d-4299-a562-22f4176ecbf8"
)

func TestPrivacyDeletionRequiresExplicitManagementApproval(t *testing.T) {
	server := fakeServer(t, newFakeHost(t, false))
	request := privacyPlanRequest(t, server, false)
	response, err := server.Plan(t.Context(), request)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(response.GetPlan().GetActions()) != 1 || response.GetPlan().GetActions()[0].GetType() != providerv0.ActionType_ACTION_TYPE_BLOCKED {
		t.Fatalf("unapproved deletion was not blocked: %v", response.GetPlan().GetActions())
	}
	if response.GetPlan().GetPolicyInputDigest() != "" {
		t.Fatal("unapproved plan unexpectedly carries policy authority")
	}

	approved := privacyPlanRequest(t, server, true)
	response, err = server.Plan(t.Context(), approved)
	if err != nil {
		t.Fatalf("approved plan: %v", err)
	}
	action := response.GetPlan().GetActions()[0]
	if action.GetType() != providerv0.ActionType_ACTION_TYPE_CREATE || action.GetResourceType() != resourcePrivacy {
		t.Fatalf("approved deletion action = %v", action)
	}
	if !privacyPreconditionMatches(action, privacyFingerprint(mustInputs(t, approved.GetDesired().GetInput()))) {
		t.Fatal("privacy action is not bound to the subject intent fingerprint")
	}
	if strings.Contains(action.String(), testDistinctID) || strings.Contains(action.String(), testManagementKey) {
		t.Fatal("privacy action disclosed subject or management credential")
	}
}

func TestPrivacyDeletionBrokerBoundaryAndNoOpSecondPlan(t *testing.T) {
	host := newFakeHost(t, false)
	server := fakeServer(t, host)
	planRequest := privacyPlanRequest(t, server, true)
	planned, err := server.Plan(t.Context(), planRequest)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	action := planned.GetPlan().GetActions()[0]
	requests := 0
	stub := posthogStub(t, map[string]http.HandlerFunc{
		"POST /api/projects/123/persons/bulk_delete/": func(w http.ResponseWriter, request *http.Request) {
			requests++
			if request.Header.Get("Authorization") != "Bearer "+testManagementKey {
				t.Errorf("management credential was not broker-injected")
			}
			var body struct {
				DistinctIDs      []string `json:"distinct_ids"`
				DeleteEvents     bool     `json:"delete_events"`
				DeleteRecordings bool     `json:"delete_recordings"`
				KeepPerson       bool     `json:"keep_person"`
			}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
			}
			if len(body.DistinctIDs) != 1 || body.DistinctIDs[0] != testDistinctID || !body.DeleteEvents || !body.DeleteRecordings || body.KeepPerson {
				t.Errorf("privacy body = %+v", body)
			}
			writeJSON(w, http.StatusAccepted, map[string]any{
				"persons_found": 1, "persons_deleted": 1, "events_queued_for_deletion": true,
				"recordings_queued_for_deletion": true, "raw_vendor_response": testManagementKey,
			})
		},
	})
	host.record(stub)
	input := planRequest.GetDesired().GetInput()
	apply, err := server.ApplyAction(t.Context(), &providerv0.ApplyActionRequest{
		Context: providerContext(t, "privacy-op", action.GetActionId(), input),
		Plan:    planned.GetPlan(), Action: action,
	})
	if err != nil {
		t.Fatalf("apply privacy: %v", err)
	}
	if requests != 1 {
		t.Fatalf("privacy request count = %d", requests)
	}
	encoded := apply.String()
	for _, forbidden := range []string{testDistinctID, testManagementKey, "raw_vendor_response"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("apply result disclosed %q", forbidden)
		}
	}
	fingerprint := privacyFingerprint(mustInputs(t, input))
	if got := apply.GetNextState().GetV1().GetProviderOwnedFields()[fieldPrivacyFingerprint].GetStringValue(); got != fingerprint {
		t.Fatalf("privacy completion fingerprint = %q", got)
	}
	cassetteBytes, err := host.cassette.Marshal()
	if err != nil {
		t.Fatalf("marshal cassette: %v", err)
	}
	for _, forbidden := range []string{testDistinctID, testManagementKey, "raw_vendor_response"} {
		if strings.Contains(string(cassetteBytes), forbidden) {
			t.Fatalf("cassette disclosed %q", forbidden)
		}
	}

	secondRequest := privacyPlanRequest(t, server, false)
	secondRequest.State = apply.GetNextState()
	second, err := server.Plan(t.Context(), secondRequest)
	if err != nil {
		t.Fatalf("second plan: %v", err)
	}
	if len(second.GetPlan().GetActions()) != 0 {
		t.Fatalf("completed privacy intent planned again: %v", second.GetPlan().GetActions())
	}
}

func TestPrivacyDeletionDoesNotRetryUnknownDelivery(t *testing.T) {
	host := newFakeHost(t, false)
	server := fakeServer(t, host)
	planRequest := privacyPlanRequest(t, server, true)
	planned, err := server.Plan(t.Context(), planRequest)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	action := planned.GetPlan().GetActions()[0]
	response, err := server.ApplyAction(t.Context(), &providerv0.ApplyActionRequest{
		Context: providerContext(t, "privacy-unknown", action.GetActionId(), planRequest.GetDesired().GetInput()),
		Plan:    planned.GetPlan(), Action: action,
		PriorCheckpoint: &providerv0.ActionCheckpoint{Delivery: providerv0.DeliveryState_DELIVERY_STATE_SENT_OUTCOME_UNKNOWN},
	})
	if err != nil {
		t.Fatalf("apply unknown delivery: %v", err)
	}
	if response.GetReceipt().GetCertainty() != providerv0.OutcomeCertainty_OUTCOME_CERTAINTY_UNCERTAIN {
		t.Fatalf("inert refusal certainty = %s", response.GetReceipt().GetCertainty())
	}
	if len(response.GetReceipt().GetDiagnostics()) != 1 || response.GetReceipt().GetDiagnostics()[0].GetCode() != DiagOutcomeUnknown {
		t.Fatalf("unknown delivery diagnostic = %v", response.GetReceipt().GetDiagnostics())
	}
	if host.cassette != nil {
		t.Fatal("unknown delivery retry reached the broker")
	}
}

func privacyPlanRequest(t *testing.T, server *Server, approved bool) *providerv0.PlanRequest {
	t.Helper()
	request := validPlanRequest()
	request.OutputTarget = nil
	request.Desired.Input["privacy_command_id"] = publicStringValue(testPrivacyCommand)
	request.Desired.Input["privacy_distinct_id"] = publicStringValue(testDistinctID)
	request.Context.Input = request.Desired.Input
	if approved {
		descriptor, err := server.descriptor("privacy.bulk-delete")
		if err != nil {
			t.Fatalf("privacy descriptor: %v", err)
		}
		responseDigest, err := server.responsePolicyDigest(descriptor.ResponseSchema)
		if err != nil {
			t.Fatalf("privacy response digest: %v", err)
		}
		request.PolicyInput = &providerv0.PolicyApprovalInput{
			PrincipalId: "operator", Permission: "privacy.suppress", ConcreteResource: "provider:posthog/workspace/environment/posthog/posthog.privacy-deletion",
			CredentialPurpose:    providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_MANAGEMENT,
			ResponsePolicyDigest: responseDigest, ApprovalId: "approval-privacy-1",
		}
	}
	return request
}

func mustInputs(t *testing.T, values map[string]*providerv0.PublicValue) inputs {
	t.Helper()
	in, err := parseInputs(values)
	if err != nil {
		t.Fatalf("parse inputs: %v", err)
	}
	return in
}
