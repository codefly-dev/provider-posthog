package provider

import (
	"net/http"
	"strings"
	"testing"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
)

func TestDoctorChecksExactProjectAndSessionReplay(t *testing.T) {
	host := newFakeHost(t, true)
	server := fakeServer(t, host)
	stub := posthogStub(t, map[string]http.HandlerFunc{
		"GET /api/projects/123/": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{
				"id": 123, "api_token": testProjectKey, "session_recording_opt_in": false,
			})
		},
	})
	host.record(stub)
	response, err := server.Doctor(t.Context(), &providerv0.DoctorRequest{
		Context: providerContext(t, "doctor", "doctor-project", validInput()),
	})
	if err != nil {
		t.Fatalf("doctor: %v", err)
	}
	if !response.GetHealthy() || len(response.GetDiagnostics()) != 1 || response.GetDiagnostics()[0].GetCode() != DiagSessionReplayDisabled {
		t.Fatalf("doctor response = %+v", response)
	}
}

func TestDoctorClassifiesStatusWithoutRawVendorBody(t *testing.T) {
	host := newFakeHost(t, true)
	server := fakeServer(t, host)
	stub := posthogStub(t, map[string]http.HandlerFunc{
		"GET /api/projects/123/": func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": testManagementKey})
		},
	})
	host.record(stub)
	response, err := server.Doctor(t.Context(), &providerv0.DoctorRequest{
		Context: providerContext(t, "doctor-auth", "doctor-project", validInput()),
	})
	if err != nil {
		t.Fatalf("doctor: %v", err)
	}
	if response.GetHealthy() || len(response.GetDiagnostics()) != 1 || response.GetDiagnostics()[0].GetCode() != DiagAuthentication {
		t.Fatalf("doctor response = %+v", response)
	}
	if strings.Contains(response.String(), testManagementKey) {
		t.Fatal("doctor diagnostic disclosed the raw vendor body")
	}
}
