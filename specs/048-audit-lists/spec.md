# Spec 048: lists and whoami in the audit

- **Status**: implemented (#139; released in 0.11.1)
- **Date**: 2026-12-13
- **Author**: the owner (accepted 2026-12-13, for 0.11.1), from a failure in hugr-platform's demo

## Summary

`GET /v1/secrets`, `GET /v1/variables` and `GET /v1/whoami` are audited, as `list` and `whoami`. Each event
carries the principals the caller came with, as every event does: its subject (the issuer and the sub), its
`role:`, `group:` and `client:` principals as taken from the token. A list also says how many entries the caller
was served, never which, and its type filter.

## Problem

A list that leaves out a secret granted to a group could not be explained from the service's side. In
hugr-platform's demo, now and then the nodes of one group did not find a secret granted to their group in their
list. Reading the same secret by name was audited for another group's node, with its roles. The failing nodes only
listed, which was not audited, and the request log names the subject only. Nobody could see whether their tokens
carried the group.

The service decides a list from the token of that request and the state as it is now. No principal is cached.
So the principals of that request say why.

## Design

- **Two kinds.**
  - `list`: `GET /v1/secrets` (`entry: secret`) and `GET /v1/variables` (`entry: variable`).
  - `whoami`: `GET /v1/whoami`.
- **The caller, as for every decision.** `principal` (`subject:<iss>|<sub>`), `actor` under a delegation grant,
  `roles`: every principal but the subject, so groups and the client too. Under a delegation grant they are the
  user's own, which decide its `use` (spec 043).
- **A list's own fields.**
  - `count`: the entries served, 0 too. No name: a list's event never says which entries.
  - `type`: the `?type=` filter, when it could be a name (the rule an audited name follows). Anything else is
    left out, never written as it came.
- **The level.** A list and whoami change nothing: like a read, a successful one is left out at
  `audit.level: changes`. A refused one (no token) is kept. Both are written at `all`, the default.
- **To OpenTelemetry**: the same record as every event, `tresor.count` and `tresor.type` among its attributes.
- **No protocol change.** The audit is the service's own (`tresor-server/1`); a field and two kinds are added.

## Enforcement & security

- Nothing new is written that the audit did not already hold for a read: the caller's principals. Group and role
  names are not secrets.
- A list names no entry: an entry's name is in the audit only when it was asked for by name.
- The type filter is recorded only when it could be a name: the audit is not a sink for what a query holds.

## Upgrading

At `audit.level: all` there are more events: a DuckDB attaching lists, the console lists and asks whoami. An
operator who does not want them sets `changes`. This goes into the release's "Upgrading to 0.11.1".

## Testing

- The API: a node's token with a group, a role and a client. Its list, a list by type, one by a type it sees none
  of, one by a filter that is no name, a list of variables, whoami, whoami with no token. Each event's principal,
  roles, entry, count and type. No entry's name, value or token in the audit.
- The levels: at `changes` a successful list and whoami are left out, a refused list kept.
- The record: `tresor.count` (0 too) and `tresor.type` on a list, neither on whoami.

## Alternatives considered

- **A debug line in the service's log.** The service has no log level, and the audit already goes to the
  collector with the trace and the correlation id.
- **The names a list served.** A long list makes a long event, and the principals already say why a secret is
  left out.
- **A field per principal kind** (groups, roles, client apart). `roles` already holds them, prefixed, as on every
  event; one shape is easier to query.

## Follow-ups

None.
