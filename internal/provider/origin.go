package provider

import (
	"net/url"
	"strings"
)

type region string

const (
	regionInvalid region = ""
	regionUS      region = "us"
	regionEU      region = "eu"
)

type origin struct {
	Raw    string
	Region region
}

var captureOrigins = map[string]region{
	"https://us.i.posthog.com": regionUS,
	"https://eu.i.posthog.com": regionEU,
}

var managementOrigins = map[string]region{
	"https://us.posthog.com": regionUS,
	"https://eu.posthog.com": regionEU,
}

func parseOrigin(raw string, admitted map[string]region) origin {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return origin{Raw: raw}
	}
	return origin{Raw: raw, Region: admitted[raw]}
}
