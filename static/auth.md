# Little Pathways auth.md

Agent registration and authentication guide for **Little Pathways Development** —
`https://littlepathways.org/` — a pediatric occupational therapy and family support
practice.

This document tells AI agents how to discover the service's registration contract
and how to use the credentials it issues. The machine-readable discovery documents
linked below are the source of truth for tooling.

## Agent audience

This document is for AI agents and assistants that act on behalf of parents,
guardians, or referrers — for example, an assistant gathering practice information
for a family or submitting a consultation inquiry on their behalf.

All published content on littlepathways.org is public and requires no credential.
Registration is only for agents that want an identifying API credential for
programmatic use of the service.

## Discovery

- Protected Resource Metadata: <https://littlepathways.org/.well-known/oauth-protected-resource>
- Authorization Server Metadata: <https://littlepathways.org/.well-known/oauth-authorization-server>

The Authorization Server metadata carries the `agent_auth` registration block:

```json
{
  "skill": "https://littlepathways.org/auth.md",
  "register_uri": "https://littlepathways.org/agent/auth",
  "claim_uri": "https://littlepathways.org/agent/auth/claim",
  "identity_types_supported": ["anonymous"],
  "anonymous": {
    "credential_types_supported": ["api_key"]
  }
}
```

## Registration

Registration endpoint: `POST https://littlepathways.org/agent/auth`

Supported registration method: **anonymous**.

Request:

```json
{
  "type": "anonymous",
  "requested_credential_type": "api_key"
}
```

Response (`201 Created`) — an `api_key` is issued immediately at pre-claim scopes,
along with a `claim_token` for the optional ownership claim below:

```json
{
  "api_key": "lpk_example",
  "token_type": "Bearer",
  "scopes": ["site.read"],
  "claim_token": "clm_example"
}
```

## Claim (optional ownership upgrade)

An anonymous registration can later be associated with a family account by
completing a claim ceremony:

1. `POST https://littlepathways.org/agent/auth/claim` with
   `{"claim_token": "clm_example", "email": "parent@example.com"}`
   — the service emails the account owner a claim link and one-time code.
2. `POST https://littlepathways.org/agent/auth/claim/complete` with
   `{"claim_token": "clm_example", "otp": "123456"}`

On success the credential's scopes are upgraded to include `inquiry.submit`.
`claim_token` values are single-use.

## Credential use

Present the issued key as an HTTP bearer credential on programmatic requests:

```
Authorization: Bearer lpk_example
```

- `api_key` credentials are long-lived but revocable by the practice at any time;
  a request with a revoked or unknown credential receives `401`.
- Credentials are per registration and must not be shared between agents.

## Scopes

- `site.read` — read public practice content programmatically (pre-claim scope).
- `inquiry.submit` — submit consultation inquiries on behalf of an associated
  family (post-claim scope).

## Methods not supported

- `identity_assertion` with ID-JAG assertions
  (`urn:ietf:params:oauth:token-type:id-jag`) — not enabled.
- `service_auth` / verified-email registration — not enabled.

Only the `anonymous` method listed in `identity_types_supported` is supported.

## Human contact

For anything beyond programmatic access, contact the practice directly:
`hello@littlepathways.org` or the consultation form at
<https://littlepathways.org/#contact>.
