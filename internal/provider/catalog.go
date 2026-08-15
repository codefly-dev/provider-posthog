package provider

import (
	"fmt"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/manifest"
)

const (
	diagNamespace             = "provider.posthog."
	DiagInvalidInput          = diagNamespace + "invalid-input"
	DiagAuthentication        = diagNamespace + "authentication"
	DiagPermission            = diagNamespace + "permission"
	DiagNotFound              = diagNamespace + "not-found"
	DiagWrongRegion           = diagNamespace + "wrong-region"
	DiagProjectMismatch       = diagNamespace + "project-mismatch"
	DiagProjectAmbiguous      = diagNamespace + "project-ambiguous"
	DiagCaptureKeyMismatch    = diagNamespace + "capture-key-mismatch"
	DiagRuntimeKeyMismatch    = diagNamespace + "runtime-key-mismatch"
	DiagProjectionDeferred    = diagNamespace + "projection-deferred"
	DiagPrivacyApproval       = diagNamespace + "privacy-approval-required"
	DiagRateLimit             = diagNamespace + "rate-limit"
	DiagTimeoutBeforeSend     = diagNamespace + "timeout-before-send"
	DiagOutcomeUnknown        = diagNamespace + "outcome-unknown"
	DiagValidation            = diagNamespace + "permanent-validation"
	DiagSchemaDrift           = diagNamespace + "schema-drift"
	DiagSessionReplayDisabled = diagNamespace + "session-replay-disabled"
	DiagRedirectDenied        = diagNamespace + "redirect-denied"
)

var diagnosticCodes = []string{
	DiagInvalidInput, DiagAuthentication, DiagPermission, DiagNotFound,
	DiagWrongRegion, DiagProjectMismatch, DiagProjectAmbiguous,
	DiagCaptureKeyMismatch, DiagRuntimeKeyMismatch, DiagProjectionDeferred,
	DiagPrivacyApproval, DiagRateLimit, DiagTimeoutBeforeSend,
	DiagOutcomeUnknown, DiagValidation, DiagSchemaDrift,
	DiagSessionReplayDisabled,
	DiagRedirectDenied,
}

func buildCatalog(m *manifest.Manifest) (*providerv0.RuntimeCatalog, error) {
	local := &manifest.Catalog{
		SchemaVersion: m.SchemaVersion, ProtocolVersion: m.ProtocolVersion,
		StateSchemaVersions: append([]uint32(nil), m.StateSchemaVersions...),
		DiagnosticCodes:     append([]string(nil), diagnosticCodes...),
	}
	runtime := &providerv0.RuntimeCatalog{
		ProtocolVersion: m.ProtocolVersion, ManifestSchemaVersion: m.SchemaVersion,
		StateSchemaVersions: append([]uint32(nil), m.StateSchemaVersions...),
		DiagnosticCodes:     append([]string(nil), diagnosticCodes...),
	}
	for _, descriptor := range m.Requests {
		digest, err := manifest.RequestDescriptorDigest(descriptor)
		if err != nil {
			return nil, err
		}
		local.Requests = append(local.Requests, manifest.CatalogRequest{ID: descriptor.ID, Digest: digest})
		runtime.Requests = append(runtime.Requests, &providerv0.RuntimeCatalogRequest{Id: descriptor.ID, Digest: digest})
	}
	for _, resourceType := range m.ResourceTypes {
		actions := append([]string(nil), resourceType.Actions...)
		local.ResourceTypes = append(local.ResourceTypes, manifest.CatalogResource{ID: resourceType.ID, Actions: actions})
		runtime.ResourceTypes = append(runtime.ResourceTypes, &providerv0.RuntimeCatalogResource{Id: resourceType.ID, Actions: actions})
	}
	for _, projection := range m.Projections {
		local.ProjectionContracts = append(local.ProjectionContracts, projection.Contract)
		runtime.ProjectionContracts = append(runtime.ProjectionContracts, projection.Contract)
	}
	digest, err := local.Digest()
	if err != nil {
		return nil, err
	}
	runtime.Digest = digest
	if _, err := m.AdmitRuntimeCatalog(runtime); err != nil {
		return nil, fmt.Errorf("derived runtime catalog is not admissible: %w", err)
	}
	return runtime, nil
}
