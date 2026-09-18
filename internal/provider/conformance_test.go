package provider

import (
	"os"
	"strings"
	"testing"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/cassette"
	"github.com/codefly-dev/core/provider/configuration"
	"github.com/codefly-dev/core/provider/manifest"
	"google.golang.org/protobuf/proto"
)

func TestManifestIsSaaSOnlyAndCapabilityNarrow(t *testing.T) {
	m, err := manifest.Load(loadManifestBytes(t))
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if m.Agent.Kind != "codefly:provider" || m.Agent.Name != "posthog" || len(m.Projections) != 1 || m.Projections[0].Contract != configuration.ProductAnalyticsContract {
		t.Fatalf("provider identity/projections = %+v %+v", m.Agent, m.Projections)
	}
	if len(m.OriginRules) != 2 {
		t.Fatalf("origin rules = %+v", m.OriginRules)
	}
	encoded := string(loadManifestBytes(t))
	for _, forbidden := range []string{"feature-flag", "error-tracking", "sentry", "apm", "opentelemetry", "reverse-proxy"} {
		if strings.Contains(strings.ToLower(encoded), forbidden) {
			t.Fatalf("manifest admits out-of-scope capability %q", forbidden)
		}
	}
	if !strings.Contains(encoded, "sandbox:\n  network: deny") {
		t.Fatal("provider process must have no direct network access")
	}
}

func TestProviderInformationMatchesPackagedCatalog(t *testing.T) {
	data := loadManifestBytes(t)
	m, err := manifest.Load(data)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	digest, err := m.Digest()
	if err != nil {
		t.Fatalf("manifest digest: %v", err)
	}
	identity := &providerv0.AgentArtifactIdentity{
		Publisher: m.Agent.Publisher, Name: m.Agent.Name, Version: m.Agent.Version,
		ArtifactDigest: "sha256:" + strings.Repeat("b", 64), ManifestDigest: digest,
	}
	server, err := NewServer(data, Identity{
		Publisher: identity.Publisher, Name: identity.Name, Version: identity.Version,
		ArtifactDigest: identity.ArtifactDigest, ManifestDigest: identity.ManifestDigest,
	})
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	information, err := server.GetProviderInformation(t.Context(), &providerv0.GetProviderInformationRequest{Artifact: identity})
	if err != nil {
		t.Fatalf("information: %v", err)
	}
	if information.GetCatalog().GetDigest() == "" || information.GetReadiness().GetProductionMutation() {
		t.Fatalf("catalog/readiness = %+v %+v", information.GetCatalog(), information.GetReadiness())
	}
	if information.GetCapabilities().GetSupportsImport() || information.GetCapabilities().GetSupportsReplace() || information.GetCapabilities().GetSupportsDelete() {
		t.Fatalf("unexpected lifecycle capabilities: %+v", information.GetCapabilities())
	}
}

func TestApplyRejectsActionOutsideProviderPlan(t *testing.T) {
	host := newFakeHost(t, true)
	server := fakeServer(t, host)
	request := validPlanRequest()
	response, err := server.Plan(t.Context(), request)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	forged := proto.Clone(response.GetPlan().GetActions()[0]).(*providerv0.PlanAction)
	forged.Output.Values["PRODUCT_ANALYTICS_BROWSER_CAPTURE_KEY"] = publicOutput("phx_hostile_management_key")
	_, err = server.ApplyAction(t.Context(), &providerv0.ApplyActionRequest{
		Context: providerContext(t, "hostile", forged.GetActionId(), request.GetDesired().GetInput()),
		Plan:    response.GetPlan(), Action: forged,
	})
	if err == nil || !strings.Contains(err.Error(), "not part") {
		t.Fatalf("forged action was not rejected: %v", err)
	}
	if len(host.outputs) != 0 {
		t.Fatal("forged output reached the host")
	}
}

func TestApplyCommitsOnlyTheBoundProjection(t *testing.T) {
	host := newFakeHost(t, true)
	server := fakeServer(t, host)
	request := validPlanRequest()
	planned, err := server.Plan(t.Context(), request)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	action := planned.GetPlan().GetActions()[0]
	applied, err := server.ApplyAction(t.Context(), &providerv0.ApplyActionRequest{
		Context: providerContext(t, "project", action.GetActionId(), request.GetDesired().GetInput()),
		Plan:    planned.GetPlan(), Action: action,
	})
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(host.outputs) != 1 || !proto.Equal(host.outputs[0], action.GetOutput()) {
		t.Fatal("host did not receive the exact bound projection")
	}
	state := applied.GetNextState().GetV1()
	if state.GetOutputDigest() != action.GetOutput().GetDigest() || state.GetOutputContract() != configuration.ProductAnalyticsContract {
		t.Fatalf("projected state = %+v", state)
	}
	if strings.Contains(applied.String(), testManagementKey) {
		t.Fatal("management credential reached projection state or receipt")
	}
}

func TestPostHogSaaSDogfood(t *testing.T) {
	if os.Getenv("POSTHOG_DOGFOOD") != "1" {
		t.Skip("set POSTHOG_DOGFOOD=1 to run the read-only SaaS dogfood")
	}
	required := func(name string) string {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			t.Fatalf("%s is required for dogfood", name)
		}
		return value
	}
	region := required("POSTHOG_DOGFOOD_REGION")
	input := validInput()
	switch region {
	case "us":
	case "eu":
		input["capture_origin"] = publicStringValue("https://eu.i.posthog.com")
		input["management_origin"] = publicStringValue("https://eu.posthog.com")
	default:
		t.Fatalf("POSTHOG_DOGFOOD_REGION must be us or eu")
	}
	input["project_id"] = publicStringValue(required("POSTHOG_DOGFOOD_PROJECT_ID"))
	input["project_key"] = publicStringValue(required("POSTHOG_DOGFOOD_PROJECT_KEY"))
	host := newFakeHost(t, true)
	host.managementKey = required("POSTHOG_DOGFOOD_PERSONAL_KEY")
	host.cassette = cassetteRecord(host.manifest.Agent.Version)
	server := fakeServer(t, host)
	response, err := server.Observe(t.Context(), &providerv0.ObserveRequest{
		Context: providerContext(t, "dogfood", "observe-project", input),
	})
	if err != nil {
		t.Fatalf("dogfood observe: %v", err)
	}
	projects := observedProjects(response.GetMaterial())
	if len(projects) != 1 || projects[0].ID != input["project_id"].GetStringValue() || projects[0].Key != input["project_key"].GetStringValue() {
		t.Fatal("dogfood did not observe the exact project and key")
	}
}

func cassetteRecord(version string) *cassette.Cassette {
	return cassette.New(cassette.ModeRecord, version)
}
