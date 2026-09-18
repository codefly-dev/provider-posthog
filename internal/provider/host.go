package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/canonical"
	"github.com/codefly-dev/core/provider/manifest"
)

type Host = providerv0.ProviderHostClient

type Option func(*Server)

func WithHost(host Host) Option {
	return func(server *Server) { server.host = host }
}

const (
	originRuleCapture    = "capture"
	originRuleManagement = "management"
)

var httpMethods = map[string]providerv0.HTTPMethod{
	"GET":  providerv0.HTTPMethod_HTTP_METHOD_GET,
	"POST": providerv0.HTTPMethod_HTTP_METHOD_POST,
}

func (s *Server) descriptor(id string) (manifest.RequestDescriptor, error) {
	for _, descriptor := range s.manifest.Requests {
		if descriptor.ID == id {
			return descriptor, nil
		}
	}
	return manifest.RequestDescriptor{}, fmt.Errorf("request descriptor %q is not packaged", id)
}

func admittedOrigin(ctx *providerv0.ProviderContext, ruleID, expected string) (*providerv0.AdmittedOrigin, error) {
	for _, admitted := range ctx.GetAdmittedOrigins() {
		if admitted.GetOriginRuleId() != ruleID {
			continue
		}
		actual := fmt.Sprintf("%s://%s", admitted.GetScheme(), admitted.GetHost())
		if admitted.GetPort() != 0 && admitted.GetPort() != 443 {
			actual = fmt.Sprintf("%s:%d", actual, admitted.GetPort())
		}
		if actual != expected || admitted.GetPrivateNetworkClass() != providerv0.PrivateNetworkClass_PRIVATE_NETWORK_CLASS_PUBLIC {
			return nil, fmt.Errorf("host admission for %q does not match the selected public SaaS origin", ruleID)
		}
		return admitted, nil
	}
	return nil, fmt.Errorf("host attested no origin for rule %q", ruleID)
}

func credentialHandles(ctx *providerv0.ProviderContext, purposes []providerv0.CredentialPurpose) ([]*providerv0.CredentialHandle, error) {
	handles := make([]*providerv0.CredentialHandle, 0, len(purposes))
	for _, purpose := range purposes {
		var selected *providerv0.CredentialHandle
		for _, handle := range ctx.GetCredentials() {
			if handle.GetPurpose() == purpose {
				selected = handle
				break
			}
		}
		if selected == nil {
			return nil, fmt.Errorf("host provided no credential handle for purpose %s", purpose)
		}
		handles = append(handles, selected)
	}
	return handles, nil
}

func (s *Server) plannedRequest(descriptorID string, origin *providerv0.AdmittedOrigin, path, body map[string]*providerv0.PublicValue, idempotencyKeys ...string) (*providerv0.PlannedRequest, error) {
	descriptor, err := s.descriptor(descriptorID)
	if err != nil {
		return nil, err
	}
	method, ok := httpMethods[descriptor.Method]
	if !ok {
		return nil, fmt.Errorf("descriptor %q has unsupported method %q", descriptorID, descriptor.Method)
	}
	descriptorDigest, err := manifest.RequestDescriptorDigest(descriptor)
	if err != nil {
		return nil, err
	}
	policyDigest, err := s.responsePolicyDigest(descriptor.ResponseSchema)
	if err != nil {
		return nil, err
	}
	purposes := make([]providerv0.CredentialPurpose, 0, len(descriptor.CredentialPurposes))
	for _, purpose := range descriptor.CredentialPurposes {
		if purpose != "management" {
			return nil, fmt.Errorf("descriptor %q uses unsupported credential purpose %q", descriptorID, purpose)
		}
		purposes = append(purposes, providerv0.CredentialPurpose_CREDENTIAL_PURPOSE_MANAGEMENT)
	}
	planned := &providerv0.PlannedRequest{
		RequestDescriptorId: descriptor.ID, RequestDescriptorDigest: descriptorDigest,
		Method: method, AdmittedOriginDigest: origin.GetAdmissionDigest(), PathParameters: path,
		Body: body, CredentialPurposes: purposes, ResponsePolicyDigest: policyDigest,
	}
	if len(idempotencyKeys) > 0 {
		planned.IdempotencyKey = idempotencyKeys[0]
	}
	return canonical.BindPlannedRequestDigest(planned)
}

func (s *Server) responsePolicyDigest(schemaID string) (string, error) {
	for _, schema := range s.manifest.ResponseSchemas {
		if schema.ID != schemaID {
			continue
		}
		encoded, err := json.Marshal(schema)
		if err != nil {
			return "", err
		}
		digest := sha256.Sum256(encoded)
		return "sha256:" + hex.EncodeToString(digest[:]), nil
	}
	return "", fmt.Errorf("response schema %q is not packaged", schemaID)
}
