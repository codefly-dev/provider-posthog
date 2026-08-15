package provider

import (
	"fmt"
	"strings"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/configuration"
)

var inputKeys = map[string]struct{}{
	"capture_origin": {}, "management_origin": {}, "project_id": {},
	"project_key": {}, "environment": {}, "privacy_command_id": {},
	"privacy_distinct_id": {},
}

type inputs struct {
	CaptureOrigin     origin
	ManagementOrigin  origin
	ProjectID         string
	ProjectKey        string
	Environment       string
	PrivacyCommandID  string
	PrivacyDistinctID string
}

func parseInputs(raw map[string]*providerv0.PublicValue) (inputs, error) {
	for key, value := range raw {
		if _, ok := inputKeys[key]; !ok {
			return inputs{}, fmt.Errorf("input %q is not declared", key)
		}
		if text, ok := publicString(value); ok && configuration.LooksSecret(text) {
			return inputs{}, fmt.Errorf("input %q carries a secret-shaped literal; credentials must be opaque host references", key)
		}
	}
	return inputs{
		CaptureOrigin:     parseOrigin(stringInput(raw, "capture_origin"), captureOrigins),
		ManagementOrigin:  parseOrigin(stringInput(raw, "management_origin"), managementOrigins),
		ProjectID:         strings.TrimSpace(stringInput(raw, "project_id")),
		ProjectKey:        strings.TrimSpace(stringInput(raw, "project_key")),
		Environment:       strings.TrimSpace(stringInput(raw, "environment")),
		PrivacyCommandID:  strings.TrimSpace(stringInput(raw, "privacy_command_id")),
		PrivacyDistinctID: strings.TrimSpace(stringInput(raw, "privacy_distinct_id")),
	}, nil
}

func stringInput(raw map[string]*providerv0.PublicValue, key string) string {
	value, _ := publicString(raw[key])
	return value
}

func publicString(value *providerv0.PublicValue) (string, bool) {
	if value == nil {
		return "", false
	}
	if _, ok := value.GetKind().(*providerv0.PublicValue_StringValue); !ok {
		return "", false
	}
	return value.GetStringValue(), true
}

func publicStringValue(value string) *providerv0.PublicValue {
	return &providerv0.PublicValue{Kind: &providerv0.PublicValue_StringValue{StringValue: value}}
}

func publicBoolValue(value bool) *providerv0.PublicValue {
	return &providerv0.PublicValue{Kind: &providerv0.PublicValue_BoolValue{BoolValue: value}}
}

func publicStringList(values ...string) *providerv0.PublicValue {
	items := make([]*providerv0.PublicValue, 0, len(values))
	for _, value := range values {
		items = append(items, publicStringValue(value))
	}
	return &providerv0.PublicValue{Kind: &providerv0.PublicValue_ListValue{ListValue: &providerv0.PublicList{Values: items}}}
}
