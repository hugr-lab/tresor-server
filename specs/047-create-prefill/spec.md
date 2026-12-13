# Spec 047: a link to the create form fills in the type and the name

- **Status**: implemented (#138; released in 0.11.1)
- **Date**: 2026-12-12
- **Author**: the owner (accepted 2026-12-12, for 0.11.1)

## Summary

The console's create form takes `?type=<type>&name=<name>` from its address and fills them in. A page that sends
someone to create a secret can name what it needs, and the person only fills in the values. Nothing is created
by the link.

## Problem

A shell that mounts the console may link to the create form for a secret it needs: a platform's protected source
lacking one, for example. The person then types the type and the name by hand, though the link knew both.

## Design

- `/create/secret?type=<type>&name=<name>`, in the console and mounted (`<basePath>/create/secret?…`). The
  microfrontend already takes its host's query as its own.
- **Only filled in.** Both fields stay editable. The provider is the type's default and the parameters are its
  template's, as when the type is picked. Nothing is submitted.
- **Only what the form would take.**
  - A type is a name: a letter, then letters, digits or `_`, 64 at most. Any such type, as one typed into the
    picker: the service knows no secret types.
  - A name is the form's own rule: no edge spaces, 200 characters at most.
  - Anything else is left out, and that field starts empty (or `s3` for the type).
- **No protocol or server change.** The console only. The test host keeps a link's query through its sign-in,
  as a host would.

## Enforcement & security

- A link fills in a form, nothing more: creating still takes an administrator pressing Create, with their own
  token, under the same checks.
- The values are shown as text in inputs, never as markup.
- The replace form ignores the query.

## Testing

- Unit (`prefillOf`): what is filled in and what is left out.
- End to end, in the test host: the link signed in to, both fields filled in, still editable.

## Alternatives considered

- **Fill in more** (the provider, parameters, references): no need yet. Parameters from a link could carry values
  a person did not mean to store.
- **Refuse an unknown type**: the console takes any type typed, so a link does too.

## Follow-ups

None.
