package provider

import (
	"strings"

	basev0 "github.com/codefly-dev/core/generated/go/codefly/base/v0"
	"github.com/codefly-dev/core/provider/sdk"
)

func diag(severity basev0.FailureDiagnostic_Severity, code, message string) *basev0.FailureDiagnostic {
	if len(message) > 2048 {
		message = message[:2048]
	}
	diagnostic, err := sdk.Diagnostic(severity, diagNamespace, strings.TrimPrefix(code, diagNamespace), message)
	if err != nil {
		return &basev0.FailureDiagnostic{Severity: severity, Code: code, Message: message}
	}
	return diagnostic
}

func hasError(diagnostics []*basev0.FailureDiagnostic) bool {
	for _, diagnostic := range diagnostics {
		if diagnostic.GetSeverity() == basev0.FailureDiagnostic_ERROR {
			return true
		}
	}
	return false
}
