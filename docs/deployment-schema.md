# Deployment YAML reference

The blast-radius mapper reads one YAML file per deployment. Unknown fields are rejected, and
every cross-reference (tool → system, tool → credential, scope → data store, …) is checked
when the file loads, so typos fail loudly.

## Top level

| Field | Type | Required | Meaning |
|---|---|---|---|
| `name` | string | yes | Shown in reports |
| `description` | string | | Shown under the title |
| `agents` | list of [Agent](#agent) | yes | |
| `tools` | list of [Tool](#tool) | yes | Tools not attached to any agent are ignored |
| `credentials` | list of [Credential](#credential) | | |
| `systems` | list of [System](#system) | | |
| `data_stores` | list of [DataStore](#datastore) | | |
| `handoffs` | list of `{from: agent, to: agent}` | | Agent output feeds another agent's context; carries both untrusted content and data downstream |
| `scoring` | mapping | | Weight overrides; see below |

## Agent

| Field | Type | Meaning |
|---|---|---|
| `id` | string | |
| `tools` | list of tool ids | What the agent can call |
| `ingests_untrusted` | list of `email`, `web`, `uploaded_docs`, `tickets`, `chat`, `code`, `other` | Where attacker-controlled text can enter its context |

## System

| Field | Type | Meaning |
|---|---|---|
| `id` | string | |
| `external` | bool (false) | Outside the organisation boundary. Sending, writing, executing or paying against an external system counts as egress |

## DataStore

| Field | Type | Meaning |
|---|---|---|
| `id`, `system` | string | The store and the system hosting it |
| `classification` | `public` \| `internal` \| `confidential` \| `restricted` | |
| `records` | int | Approximate record (or object) count |
| `contains` | string | Free text for the report |

## Credential

| Field | Type | Meaning |
|---|---|---|
| `id`, `system` | string | |
| `scopes` | list of Scope | What the credential is **granted** |

Scope: `name`, optional `store` (omit for scopes that reach no data, e.g. `refunds.create`),
`ops` (any of `read`, `write`, `delete`; default `[read]`), and optional
`max_records_per_session` for row-level or per-session scoping (e.g. a token minted per ticket
that can only read the requester's record).

## Tool

| Field | Type | Default | Meaning |
|---|---|---|---|
| `id` | string | | |
| `action` | `read` \| `write` \| `send` \| `execute` \| `pay` \| `delete` | | |
| `target` | system id | | |
| `credential` | credential id | none | |
| `scopes_used` | list of scope names | all granted | What the tool actually needs; the rest is reported as excess privilege |
| `reversible` | bool | true | |
| `requires_approval` | bool | false | A human approves each call |
| `egress` | bool | false | Can move data outside the organisation (also inferred from external targets) |
| `recipient_constraint` | `any` \| `allowlist` \| `internal_only` | `any` | Who an egress tool can reach |
| `max_value_usd` | number | unlimited | Per-call cap for `pay` tools |

## Scoring overrides

```yaml
scoring:
  class: {restricted: 12}          # w_class
  action: {pay: 4}                 # w_action
  op: {delete: 3}                  # op_factor
  recipient: {allowlist: 0.5}
  approval_gate: 0.3
  irreversible: 2
  no_untrusted_reach: 0.5
  trifecta: 1.5
  index_k: 250
  default_pay_limit_usd: 1000000
```

## Modelling tips

* **Model the credential, not the intent.** If the tool runs SQL with a service account, the
  scope is whatever that account can do.
* **A shell inherits its environment.** Give `run_shell`-style tools the credential the
  process actually holds, with no `scopes_used`.
* **Fetching a URL is egress.** A GET to an attacker-chosen host can carry data in the path or
  query string.
* **A payment memo is a text field.** Paying an external party can carry data too; that is
  why `pay` on an external system counts as egress.
* **Splits need explicit handoffs.** If agent A's free-text output reaches agent B, declare
  `handoffs: [{from: A, to: B}]`. A schema-validated handoff with no free text can reasonably be
  left out; say so in a comment.
