package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	basev0 "github.com/codefly-dev/core/generated/go/codefly/base/v0"
	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
)

var (
	projectIDPattern   = regexp.MustCompile(`^[1-9][0-9]*$`)
	projectKeyPattern  = regexp.MustCompile(`^phc_[A-Za-z0-9_-]{8,}$`)
	environmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	uuidPattern        = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

func (s *Server) Validate(_ context.Context, request *providerv0.ValidateRequest) (*providerv0.ValidateResponse, error) {
	in, err := parseInputs(request.GetContext().GetInput())
	if err != nil {
		return &providerv0.ValidateResponse{Valid: false, Diagnostics: []*basev0.FailureDiagnostic{
			diag(basev0.FailureDiagnostic_ERROR, DiagInvalidInput, err.Error()),
		}}, nil
	}
	diagnostics := validateInputs(in)
	return &providerv0.ValidateResponse{Valid: !hasError(diagnostics), Diagnostics: diagnostics}, nil
}

func validateInputs(in inputs) []*basev0.FailureDiagnostic {
	var diagnostics []*basev0.FailureDiagnostic
	invalid := func(format string, args ...any) {
		diagnostics = append(diagnostics, diag(basev0.FailureDiagnostic_ERROR, DiagInvalidInput, fmt.Sprintf(format, args...)))
	}
	if !projectIDPattern.MatchString(in.ProjectID) {
		invalid("project_id must be a positive PostHog project id")
	}
	if !projectKeyPattern.MatchString(in.ProjectKey) {
		invalid("project_key must be a public phc_ PostHog project key")
	}
	if !environmentPattern.MatchString(in.Environment) {
		invalid("environment must be 1-64 letters, digits, dots, underscores, or hyphens")
	}
	if in.CaptureOrigin.Region == regionInvalid {
		invalid("capture_origin %q is not an admitted PostHog SaaS capture origin", in.CaptureOrigin.Raw)
	}
	if in.ManagementOrigin.Region == regionInvalid {
		invalid("management_origin %q is not an admitted PostHog SaaS management origin", in.ManagementOrigin.Raw)
	}
	if in.CaptureOrigin.Region != regionInvalid && in.ManagementOrigin.Region != regionInvalid && in.CaptureOrigin.Region != in.ManagementOrigin.Region {
		diagnostics = append(diagnostics, diag(basev0.FailureDiagnostic_ERROR, DiagWrongRegion,
			"capture_origin and management_origin must select the same PostHog region"))
	}
	if (in.PrivacyCommandID == "") != (in.PrivacyDistinctID == "") {
		invalid("privacy_command_id and privacy_distinct_id must be supplied together")
	}
	if in.PrivacyCommandID != "" && !uuidPattern.MatchString(in.PrivacyCommandID) {
		invalid("privacy_command_id must be a UUID")
	}
	if in.PrivacyDistinctID != "" && (len(in.PrivacyDistinctID) > 200 || strings.ContainsAny(in.PrivacyDistinctID, "\r\n")) {
		invalid("privacy_distinct_id must contain at most 200 bytes and no line breaks")
	}
	return diagnostics
}
