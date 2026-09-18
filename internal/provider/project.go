package provider

import (
	"strconv"

	providerv0 "github.com/codefly-dev/core/generated/go/codefly/services/provider/v0"
	"github.com/codefly-dev/core/provider/sdk"
)

type filteredResponse map[string]*providerv0.PublicValue

func decodeFiltered(response *providerv0.ExecuteRequestResponse) (filteredResponse, error) {
	fields, err := sdk.DecodeFilteredResponse(response)
	if err != nil {
		return nil, err
	}
	return filteredResponse(fields), nil
}

func (fields filteredResponse) string(selector string) string {
	value := fields[selector]
	if text, ok := publicString(value); ok {
		return text
	}
	if value != nil {
		if _, ok := value.GetKind().(*providerv0.PublicValue_IntegerValue); ok {
			return strconv.FormatInt(value.GetIntegerValue(), 10)
		}
	}
	return ""
}

func (fields filteredResponse) bool(selector string) bool {
	value := fields[selector]
	if value == nil {
		return false
	}
	if _, ok := value.GetKind().(*providerv0.PublicValue_BoolValue); !ok {
		return false
	}
	return value.GetBoolValue()
}

const (
	resourceProject    = "posthog.project"
	resourcePrivacy    = "posthog.privacy-deletion"
	fieldProjectID     = "project_id"
	fieldProjectKey    = "project_key"
	fieldProjectName   = "project_name"
	fieldProjectUUID   = "project_uuid"
	fieldOrganization  = "organization_id"
	fieldSessionReplay = "session_replay_enabled"
)

type observedProject struct {
	ID                   string
	Key                  string
	Name                 string
	UUID                 string
	Organization         string
	SessionReplayEnabled bool
}

func projectResource(project observedProject, accountID string) *providerv0.MaterialResourceObservation {
	return &providerv0.MaterialResourceObservation{
		Identity:  remoteIdentity(accountID, resourceProject, project.ID),
		Ownership: providerv0.Ownership_OWNERSHIP_OBSERVED,
		ProviderOwnedFields: map[string]*providerv0.PublicValue{
			fieldProjectID: publicStringValue(project.ID), fieldProjectKey: publicStringValue(project.Key),
			fieldProjectName: publicStringValue(project.Name), fieldProjectUUID: publicStringValue(project.UUID),
			fieldOrganization: publicStringValue(project.Organization), fieldSessionReplay: publicBoolValue(project.SessionReplayEnabled),
		},
	}
}

func observedProjects(observation *providerv0.MaterialObservation) []observedProject {
	var projects []observedProject
	for _, resource := range observation.GetResources() {
		if resource.GetIdentity().GetResourceType() != resourceProject {
			continue
		}
		fields := resource.GetProviderOwnedFields()
		projects = append(projects, observedProject{
			ID: resource.GetIdentity().GetRemoteId(), Key: fields[fieldProjectKey].GetStringValue(),
			Name: fields[fieldProjectName].GetStringValue(), UUID: fields[fieldProjectUUID].GetStringValue(),
			Organization: fields[fieldOrganization].GetStringValue(), SessionReplayEnabled: fields[fieldSessionReplay].GetBoolValue(),
		})
	}
	return projects
}

func remoteIdentity(accountID, resourceType, remoteID string) *providerv0.RemoteIdentity {
	return &providerv0.RemoteIdentity{Provider: "posthog", AccountId: accountID, ResourceType: resourceType, RemoteId: remoteID}
}
