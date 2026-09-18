package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/codefly-dev/core/provider/artifact"
	"github.com/codefly-dev/core/resources"
)

func TestRunProducesVerifiedProviderLayout(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "provider-posthog")
	if err := os.WriteFile(binary, []byte("provider binary"), 0o755); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	manifestPath := filepath.Join("..", "..", "provider.codefly.yaml")
	out := filepath.Join(root, "dist")
	if err := run(binary, manifestPath, out); err != nil {
		t.Fatalf("package: %v", err)
	}
	verified, err := artifact.VerifyLayout(out, &resources.Agent{
		Kind: resources.ProviderAgent, Publisher: "codefly.dev", Name: "posthog", Version: "0.1.0",
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verified.Descriptor.ArtifactDigest == "" || verified.Descriptor.ManifestDigest == "" {
		t.Fatal("verified package lacks bound digests")
	}
}
