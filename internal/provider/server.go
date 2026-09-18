// Package provider implements the PostHog SaaS provider agent for Codefly.
package provider

import (
	"fmt"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/manifest"
	"github.com/codefly-dev/core/provider/sdk"
)

type Identity struct {
	Publisher      string
	Name           string
	Version        string
	ArtifactDigest string
	ManifestDigest string
}

type Server struct {
	*sdk.Base
	manifest       *manifest.Manifest
	catalog        *providerv0.RuntimeCatalog
	artifactDigest string
	manifestDigest string
	catalogDigest  string
	host           Host
}

var _ providerv0.ProviderServer = (*Server)(nil)

func NewServer(manifestBytes []byte, identity Identity, options ...Option) (*Server, error) {
	m, err := manifest.Load(manifestBytes)
	if err != nil {
		return nil, fmt.Errorf("packaged manifest is invalid: %w", err)
	}
	manifestDigest, err := m.Digest()
	if err != nil {
		return nil, err
	}
	if identity.ManifestDigest != manifestDigest {
		return nil, fmt.Errorf("artifact manifest digest does not match packaged manifest")
	}
	if identity.Publisher != m.Agent.Publisher || identity.Name != m.Agent.Name || identity.Version != m.Agent.Version {
		return nil, fmt.Errorf("artifact identity does not match packaged manifest agent")
	}
	catalog, err := buildCatalog(m)
	if err != nil {
		return nil, err
	}
	information := &providerv0.GetProviderInformationResponse{
		Artifact: &providerv0.AgentArtifactIdentity{
			Publisher: identity.Publisher, Name: identity.Name, Version: identity.Version,
			ArtifactDigest: identity.ArtifactDigest, ManifestDigest: identity.ManifestDigest,
		},
		Catalog: catalog,
		Capabilities: &providerv0.ProviderCapabilities{
			SupportsImport: false, SupportsReplace: false, SupportsDelete: false, SupportsStateUpgrade: false,
		},
		Readiness: &providerv0.ProviderReadiness{ProductionObserve: true, ProductionMutation: false},
	}
	base, err := sdk.NewBase(information)
	if err != nil {
		return nil, err
	}
	server := &Server{
		Base: base, manifest: m, catalog: catalog,
		artifactDigest: identity.ArtifactDigest, manifestDigest: identity.ManifestDigest, catalogDigest: catalog.GetDigest(),
	}
	for _, option := range options {
		option(server)
	}
	return server, nil
}
