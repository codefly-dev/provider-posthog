# provider-posthog

`provider-posthog` is a SaaS-only `codefly:provider` agent that binds one exact
PostHog project and projects
`codefly.dev/configuration/product-analytics@1` for product analytics and
session replay.

It does not create a PostHog service, run an ingest proxy, or expose feature
flags, error tracking, APM, or tracing configuration.

## SaaS boundary

The provider admits only matching regional PostHog origins:

| Region | Browser/server capture | Management |
| --- | --- | --- |
| US | `https://us.i.posthog.com` | `https://us.posthog.com` |
| EU | `https://eu.i.posthog.com` | `https://eu.posthog.com` |

Origins must be canonical HTTPS origins with no path, query, fragment, user
information, or custom port. Cross-region pairs are rejected. Redirects are
never followed. The provider process declares `network: deny`; every admitted
request passes through the host broker, which pins public DNS results, injects
credentials, enforces request budgets, and filters the response.

## Binding inputs

| Input | Meaning |
| --- | --- |
| `capture_origin` | Exact admitted regional capture origin |
| `management_origin` | Exact admitted regional management origin |
| `project_id` | Exact numeric PostHog project ID |
| `project_key` | Public `phc_` project capture key |
| `environment` | Value projected as `PRODUCT_ANALYTICS_ENVIRONMENT` |
| `privacy_command_id` | Optional unique UUID for one privacy deletion intent |
| `privacy_distinct_id` | PostHog distinct ID; required with `privacy_command_id` |

Observation retrieves the configured project by ID and checks that PostHog
returns both that ID and the configured public project key. Missing, ambiguous,
or drifted observations block projection.

## Credential separation

- The personal/management API key remains in the host vault. The provider gets
  a single-use opaque broker handle and never receives its bytes.
- The browser receives only the public `phc_` project key returned for the
  selected project.
- Server capture receives a runtime-only opaque reference. Its safe fingerprint
  must match the observed public project key before projection.
- `product-analytics@1` contains no management or privacy credential key.

The output consists only of mode, project, environment, regional capture
origins, the public browser key, and the opaque server runtime reference.

## Privacy deletion

Suppression/deletion is an explicit critical lifecycle action, not ambient
application configuration. Supplying a command and distinct ID does nothing
until the host binds a `privacy.suppress` approval to the management credential
and the manifest's filtered response policy.

The approved action calls PostHog's project-scoped bulk person deletion API
with event and session-recording deletion enabled. The subject identifier
leaves the Codefly control plane only in the broker request. Output,
diagnostics, receipts, cassettes, and durable provider state retain only a
non-reversible intent fingerprint and safe deletion counts. A delivery with an
unknown prior outcome is not retried.

## Development

```bash
make test
make vet
make package
```

`make package` produces the verified provider layout under `dist/`.

The read-only SaaS dogfood is opt-in and observes only the selected project:

```bash
POSTHOG_DOGFOOD=1 \
POSTHOG_DOGFOOD_REGION=us \
POSTHOG_DOGFOOD_PROJECT_ID=12345 \
POSTHOG_DOGFOOD_PROJECT_KEY=phc_... \
POSTHOG_DOGFOOD_PERSONAL_KEY=phx_... \
go test ./internal/provider -run TestPostHogSaaSDogfood
```

Use a dedicated least-privilege dogfood project and personal key. The dogfood
does not run the privacy mutation.
