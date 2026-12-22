# Spec 053: a roles or groups claim that is a plain string

- **Status**: implemented (#149; released in 0.11.4)
- **Date**: 2026-12-22
- **Author**: the owner (accepted 2026-12-22)
- **Asked by**: the duckdb-acl session, from hugr-platform #104: a node now and then did not see its secret

## Summary

A `roles_claim` or `groups_claim` that is a plain string is read as a list of one name, whole.

## Problem

- Some IdPs send a single value as a string, not as a list of one. The service reads only lists and objects, so such a
  caller has no roles or no groups, and is refused what they may use.
- Keycloak does it by a race: with a group membership mapper that has no `multivalued` in its config, simultaneous first
  logins may get `"groups": "hugr-nodes"`, or no claim at all. The duckdb-acl session measured it on Keycloak 26.6.4:
  7 of 9568 logins; with `multivalued: "true"` in the mapper's config, 0 of 4784.

## Design

- `"groups": "hugr-nodes"` gives `group:hugr-nodes`, as `["hugr-nodes"]` does. The same for roles.
- **The string is one name, never split** at spaces or commas: a name may contain them, and a guess would give a
  principal the IdP did not name.
- An empty string is nothing. A number, a boolean, a string in the middle of a dotted path: nothing, as before.
- `ignore_roles` and the leading `/` of Keycloak's groups apply as to a list's items.
- **The docs** say it, and give the mapper's key for Keycloak.

No setting, route or schema changes.

## Enforcement & security

- The claim is in a token whose signature is verified, under the name the operator configured. Its value was trusted
  already when it came in a list.
- **What it opens**: an issuer whose setting names a claim that is a string (`email`, `scope`) gave nothing, and now
  gives that string as a role or a group. It matters only where a grant, or the admins, name exactly that. The docs say
  to check the claim, as for objects (spec 006).
- **An absent claim stays absent**: the caller has no groups. Only the IdP's configuration mends that.

## Testing

- A string for roles, for groups and at the end of a dotted path; with spaces and commas; empty; ignored by
  `ignore_roles`; a group's path. A number and a string in the middle of the path give nothing.

## Alternatives considered

- **Refuse such a token**: a clear error, but it refuses people whose IdP always sends a single value so.
- **Leave it to the IdP's configuration**: needed for the absent claim anyway, but a value that is there and is
  understood should not be dropped in silence.
