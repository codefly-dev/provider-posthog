package provider

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/network/urlguard"
	"github.com/codefly-dev/core/provider/broker"
	"github.com/codefly-dev/core/provider/canonical"
	"github.com/codefly-dev/core/provider/cassette"
	"github.com/codefly-dev/core/provider/credentials"
	"github.com/codefly-dev/core/provider/manifest"
	"github.com/codefly-dev/core/provider/responsepolicy"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

const (
	testManagementKey = "phx_0123456789abcdefghijklmnopqrstuvwxyz"
	testProjectKey    = "phc_public_project_capture_key"
	testPublicIP      = "203.0.113.10"
)

type fakeHost struct {
	t             *testing.T
	manifest      *manifest.Manifest
	vault         *credentials.Vault
	checkpoints   *checkpointStore
	cassette      *cassette.Cassette
	clientFor     func(urlguard.Origin, urlguard.Resolution) *http.Client
	resolver      *net.Resolver
	readOnly      bool
	managementKey string
	outputs       []*providerv0.OutputProposal
}

func newFakeHost(t *testing.T, readOnly bool) *fakeHost {
	t.Helper()
	m, err := manifest.Load(loadManifestBytes(t))
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	return &fakeHost{
		t: t, manifest: m, vault: credentials.NewVault(), checkpoints: &checkpointStore{latest: map[string]*providerv0.ActionCheckpoint{}},
		readOnly: readOnly, managementKey: testManagementKey,
	}
}

func (h *fakeHost) record(server *httptest.Server) {
	h.cassette = cassette.New(cassette.ModeRecord, h.manifest.Agent.Version)
	h.clientFor = dialLocal(server.Listener.Addr().String())
	h.resolver = stubResolver(h.t, testPublicIP)
}

func (h *fakeHost) replay() {
	data, err := h.cassette.Marshal()
	if err != nil {
		h.t.Fatalf("marshal cassette: %v", err)
	}
	if strings.Contains(string(data), h.managementKey) {
		h.t.Fatal("cassette persisted a management credential")
	}
	h.cassette, err = cassette.Load(data, h.manifest.Agent.Version)
	if err != nil {
		h.t.Fatalf("load cassette: %v", err)
	}
	h.clientFor = nil
	h.resolver = nil
}

func (h *fakeHost) ExecuteRequest(ctx context.Context, request *providerv0.ExecuteRequestRequest, _ ...grpc.CallOption) (*providerv0.ExecuteRequestResponse, error) {
	action, err := h.brokerAction(request)
	if err != nil {
		return nil, err
	}
	bound, err := h.bindCredentials(request)
	if err != nil {
		return nil, err
	}
	session, err := broker.New(broker.Config{
		Manifest: h.manifest, Action: action, Binding: request.GetContext().GetOffline().GetBinding(), Budget: request.GetContext().GetBudget(),
		ReadOnly: h.readOnly, Vault: h.vault, Sink: rejectCapture{}, Checkpoints: h.checkpoints, Cassette: h.cassette,
		ClientFor: h.clientFor, Resolver: h.resolver, Deadlines: urlguard.DefaultDeadlines(),
	})
	if err != nil {
		return nil, err
	}
	return session.Execute(ctx, bound)
}

func (h *fakeHost) RecordCheckpoint(_ context.Context, request *providerv0.RecordCheckpointRequest, _ ...grpc.CallOption) (*providerv0.RecordCheckpointResponse, error) {
	h.checkpoints.latest[request.GetCheckpoint().GetOperation().GetActionId()] = request.GetCheckpoint()
	return &providerv0.RecordCheckpointResponse{Durable: true, StateGeneration: 1}, nil
}

func (h *fakeHost) ResolveCapture(context.Context, *providerv0.ResolveCaptureRequest, ...grpc.CallOption) (*providerv0.ResolveCaptureResponse, error) {
	return &providerv0.ResolveCaptureResponse{}, nil
}

func (h *fakeHost) ProposeOutput(_ context.Context, request *providerv0.ProposeOutputRequest, _ ...grpc.CallOption) (*providerv0.ProposeOutputResponse, error) {
	h.outputs = append(h.outputs, proto.Clone(request.GetProposal()).(*providerv0.OutputProposal))
	return &providerv0.ProposeOutputResponse{
		Durable: true, Generation: request.GetProposal().GetTargetGeneration(), Digest: request.GetProposal().GetDigest(),
	}, nil
}

func (h *fakeHost) brokerAction(request *providerv0.ExecuteRequestRequest) (*providerv0.PlanAction, error) {
	var descriptor manifest.RequestDescriptor
	for _, candidate := range h.manifest.Requests {
		if candidate.ID == request.GetRequest().GetRequestDescriptorId() {
			descriptor = candidate
			break
		}
	}
	remoteID := ""
	if len(descriptor.RemoteIDParameters) == 1 {
		remoteID = request.GetRequest().GetPathParameters()[descriptor.RemoteIDParameters[0]].GetStringValue()
	}
	action := &providerv0.PlanAction{
		ActionId: request.GetContext().GetOperation().GetActionId(), ResourceType: descriptor.ResourceType,
		Ownership: providerv0.Ownership_OWNERSHIP_OBSERVED, Requests: []*providerv0.PlannedRequest{request.GetRequest()},
	}
	if descriptor.ReadOnly {
		action.Type = providerv0.ActionType_ACTION_TYPE_NO_OP
		action.RemoteIdentity = remoteIdentity(request.GetContext().GetOffline().GetAccountIdentity(), descriptor.ResourceType, remoteID)
	} else {
		action.Type = providerv0.ActionType_ACTION_TYPE_CREATE
		action.Ownership = providerv0.Ownership_OWNERSHIP_OWNED
		action.ProspectiveRemoteId = remoteID
	}
	if err := canonical.ValidatePlanAction(action); err != nil {
		return nil, err
	}
	return action, nil
}

func (h *fakeHost) bindCredentials(request *providerv0.ExecuteRequestRequest) (*providerv0.ExecuteRequestRequest, error) {
	origin := urlguard.Origin{Scheme: request.GetOrigin().GetScheme(), Host: request.GetOrigin().GetHost(), Port: request.GetOrigin().GetPort()}
	var handles []*providerv0.CredentialHandle
	for _, purpose := range request.GetRequest().GetCredentialPurposes() {
		handle, err := h.vault.Mint(h.managementKey, credentials.Scope{
			Principal: "operator", Organization: "org", ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
			Binding: request.GetContext().GetOffline().GetBinding(), PlanID: request.GetContext().GetOperation().GetPlanId(),
			ActionID: request.GetContext().GetOperation().GetActionId(), RequestDigest: request.GetRequest().GetRequestDigest(),
			Purpose: purpose, Origin: origin, Method: request.GetRequest().GetMethod(),
			Injection: credentials.Injection{Kind: credentials.InjectBearer}, MaxUses: 1, TTL: time.Hour,
		})
		if err != nil {
			return nil, err
		}
		handles = append(handles, handle)
	}
	bound := proto.Clone(request).(*providerv0.ExecuteRequestRequest)
	bound.Context.Credentials = handles
	bound.CredentialHandles = handles
	return bound, nil
}

func fakeServer(t *testing.T, host Host) *Server {
	t.Helper()
	data := loadManifestBytes(t)
	m, err := manifest.Load(data)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	digest, err := m.Digest()
	if err != nil {
		t.Fatalf("manifest digest: %v", err)
	}
	server, err := NewServer(data, Identity{
		Publisher: m.Agent.Publisher, Name: m.Agent.Name, Version: m.Agent.Version,
		ArtifactDigest: "sha256:" + strings.Repeat("b", 64), ManifestDigest: digest,
	}, WithHost(host))
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return server
}

func loadManifestBytes(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "provider.codefly.yaml"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	return data
}

func validInput() map[string]*providerv0.PublicValue {
	return map[string]*providerv0.PublicValue{
		"capture_origin": publicStringValue("https://us.i.posthog.com"), "management_origin": publicStringValue("https://us.posthog.com"),
		"project_id": publicStringValue("123"), "project_key": publicStringValue(testProjectKey), "environment": publicStringValue("production"),
	}
}

func testBinding() *providerv0.BindingAddress {
	return &providerv0.BindingAddress{WorkspaceId: "workspace", EnvironmentId: "environment", BindingId: "posthog"}
}

func admittedOriginFor(t *testing.T, rule, raw string) *providerv0.AdmittedOrigin {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(raw, "https://"), ":")
	origin := &providerv0.AdmittedOrigin{
		OriginRuleId: rule, Scheme: "https", Host: parts[0], Port: 443,
		PrivateNetworkClass: providerv0.PrivateNetworkClass_PRIVATE_NETWORK_CLASS_PUBLIC,
	}
	digest, err := canonical.AdmittedOriginDigest(origin)
	if err != nil {
		t.Fatalf("origin digest: %v", err)
	}
	origin.AdmissionDigest = digest
	return origin
}

func providerContext(t *testing.T, operationID, actionID string, input map[string]*providerv0.PublicValue) *providerv0.ProviderContext {
	t.Helper()
	capture, _ := publicString(input["capture_origin"])
	management, _ := publicString(input["management_origin"])
	return &providerv0.ProviderContext{
		Offline: &providerv0.OfflineProviderContext{
			Binding: testBinding(), Mode: providerv0.HostMode_HOST_MODE_PRODUCTION, Input: input, AccountIdentity: "org-id",
		},
		Credentials: []*providerv0.CredentialHandle{{Handle: "opaque-management", Purpose: providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_MANAGEMENT}},
		AdmittedOrigins: []*providerv0.AdmittedOrigin{
			admittedOriginFor(t, originRuleCapture, capture), admittedOriginFor(t, originRuleManagement, management),
		},
		Operation: &providerv0.OperationIdentity{OperationId: operationID, AttemptId: "attempt-1", ActionId: actionID, PlanId: "plan-1"},
		Budget:    &providerv0.RequestBudget{RequestCount: 10, RequestBytes: 32768, ResponseBytes: 262144},
	}
}

func posthogStub(t *testing.T, routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	for route, handler := range routes {
		mux.HandleFunc(route, handler)
	}
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	return server
}

type checkpointStore struct {
	latest map[string]*providerv0.ActionCheckpoint
}

func (c *checkpointStore) Latest(_ context.Context, operation *providerv0.OperationIdentity) (*providerv0.ActionCheckpoint, error) {
	return c.latest[operation.GetActionId()], nil
}

type rejectCapture struct{}

func (rejectCapture) Put(context.Context, responsepolicy.SinkTarget, string) (*providerv0.OpaqueReference, error) {
	return nil, errors.New("PostHog response schemas do not admit secret capture")
}

func dialLocal(address string) func(urlguard.Origin, urlguard.Resolution) *http.Client {
	return func(urlguard.Origin, urlguard.Resolution) *http.Client {
		return &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, address)
				},
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
}

func stubResolver(t *testing.T, ip string) *net.Resolver {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen DNS: %v", err)
	}
	t.Cleanup(func() { _ = packet.Close() })
	answer := net.ParseIP(ip).To4()
	go func() {
		buffer := make([]byte, 512)
		for {
			n, from, err := packet.ReadFrom(buffer)
			if err != nil {
				return
			}
			if response := dnsAnswer(buffer[:n], answer); response != nil {
				_, _ = packet.WriteTo(response, from)
			}
		}
	}()
	address := packet.LocalAddr().String()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", address)
	}}
}

func dnsAnswer(query []byte, ip net.IP) []byte {
	if len(query) < 12 {
		return nil
	}
	end := 12
	for end < len(query) && query[end] != 0 {
		end += int(query[end]) + 1
	}
	if end >= len(query) || end+5 > len(query) {
		return nil
	}
	questionEnd := end + 5
	qtype := int(query[end+1])<<8 | int(query[end+2])
	response := append([]byte{}, query[0], query[1], 0x81, 0x80, 0x00, 0x01)
	if qtype == 1 {
		response = append(response, 0x00, 0x01)
	} else {
		response = append(response, 0x00, 0x00)
	}
	response = append(response, 0x00, 0x00, 0x00, 0x00)
	response = append(response, query[12:questionEnd]...)
	if qtype == 1 {
		response = append(response, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 30, 0, 4, ip[0], ip[1], ip[2], ip[3])
	}
	return response
}
