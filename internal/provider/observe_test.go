package provider

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"google.golang.org/protobuf/encoding/protojson"
)

func TestValidateAdmitsOnlyMatchingPostHogRegions(t *testing.T) {
	server := fakeServer(t, newFakeHost(t, true))
	for _, region := range []struct {
		capture    string
		management string
	}{
		{"https://us.i.posthog.com", "https://us.posthog.com"},
		{"https://eu.i.posthog.com", "https://eu.posthog.com"},
	} {
		input := validInput()
		input["capture_origin"] = publicStringValue(region.capture)
		input["management_origin"] = publicStringValue(region.management)
		response, err := server.Validate(t.Context(), &providerv0.ValidateRequest{Context: &providerv0.OfflineProviderContext{Input: input}})
		if err != nil || !response.GetValid() {
			t.Fatalf("valid region pair %s/%s rejected: %v %v", region.capture, region.management, err, response.GetDiagnostics())
		}
	}

	for name, mutate := range map[string]func(map[string]*providerv0.PublicValue){
		"cross-region": func(input map[string]*providerv0.PublicValue) {
			input["capture_origin"] = publicStringValue("https://eu.i.posthog.com")
		},
		"custom-host": func(input map[string]*providerv0.PublicValue) {
			input["management_origin"] = publicStringValue("https://posthog.example.com")
		},
		"path": func(input map[string]*providerv0.PublicValue) {
			input["capture_origin"] = publicStringValue("https://us.i.posthog.com/capture")
		},
	} {
		t.Run(name, func(t *testing.T) {
			input := validInput()
			mutate(input)
			response, err := server.Validate(t.Context(), &providerv0.ValidateRequest{Context: &providerv0.OfflineProviderContext{Input: input}})
			if err != nil || response.GetValid() {
				t.Fatalf("invalid origins admitted: %v %v", err, response.GetDiagnostics())
			}
		})
	}
}

func TestObserveUsesBrokerFilteringAndNeverDisclosesSecrets(t *testing.T) {
	host := newFakeHost(t, true)
	server := fakeServer(t, host)
	stub := posthogStub(t, map[string]http.HandlerFunc{
		"GET /api/projects/123/": func(w http.ResponseWriter, request *http.Request) {
			if request.Header.Get("Authorization") != "Bearer "+testManagementKey {
				t.Errorf("management credential was not broker-injected")
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"id": 123, "uuid": "5ef8c909-d925-4b55-9fd9-9d2748d9cf90", "name": "Product", "organization": "org-id",
				"api_token": testProjectKey, "session_recording_opt_in": true,
				"secret_api_token": testManagementKey, "secret_api_token_backup": "phx_backup_secret_value", "raw_vendor_body": testManagementKey,
			})
		},
	})
	host.record(stub)
	request := &providerv0.ObserveRequest{Context: providerContext(t, "observe", "observe-project", validInput())}
	recorded, err := server.Observe(t.Context(), request)
	if err != nil {
		t.Fatalf("observe record: %v", err)
	}
	host.replay()
	replayed, err := server.Observe(t.Context(), request)
	if err != nil {
		t.Fatalf("observe replay: %v", err)
	}
	if recorded.GetMaterial().GetComplete() != replayed.GetMaterial().GetComplete() || len(observedProjects(replayed.GetMaterial())) != 1 {
		t.Fatalf("record/replay observation mismatch")
	}
	project := observedProjects(replayed.GetMaterial())[0]
	if project.ID != "123" || project.Key != testProjectKey || !project.SessionReplayEnabled {
		t.Fatalf("unexpected observed project: %+v", project)
	}
	encoded, err := protojson.Marshal(replayed)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	for _, forbidden := range []string{testManagementKey, "phx_backup_secret_value", "raw_vendor_body"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("filtered observation disclosed %q", forbidden)
		}
	}
}

func TestObserveDeniesRedirectWithoutFollowingIt(t *testing.T) {
	host := newFakeHost(t, true)
	server := fakeServer(t, host)
	followed := 0
	stub := posthogStub(t, map[string]http.HandlerFunc{
		"GET /api/projects/123/": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://eu.posthog.com/redirect-target")
			w.WriteHeader(http.StatusTemporaryRedirect)
		},
		"GET /redirect-target": func(w http.ResponseWriter, _ *http.Request) {
			followed++
			w.WriteHeader(http.StatusOK)
		},
	})
	host.record(stub)
	_, err := server.Observe(t.Context(), &providerv0.ObserveRequest{
		Context: providerContext(t, "redirect", "observe-project", validInput()),
	})
	if err == nil || !strings.Contains(err.Error(), DiagRedirectDenied) {
		t.Fatalf("expected redirect denial, got %v", err)
	}
	if followed != 0 {
		t.Fatalf("redirect target was followed %d times", followed)
	}
}

func TestObserveRejectsHostOriginDrift(t *testing.T) {
	host := newFakeHost(t, true)
	server := fakeServer(t, host)
	context := providerContext(t, "drift", "observe-project", validInput())
	context.AdmittedOrigins[1] = admittedOriginFor(t, originRuleManagement, "https://eu.posthog.com")
	_, err := server.Observe(t.Context(), &providerv0.ObserveRequest{Context: context})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("host origin drift was not rejected: %v", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
