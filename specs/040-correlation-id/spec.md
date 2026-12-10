# Spec 040: a statement's correlation id (X-Correlation-Id) in the audit and the log

- **Status**: implemented (#127; released in 0.10.0)
- **Date**: 2026-12-09
- **Author**: tresor-server

## Summary

A client may send `X-Correlation-Id` (tresor specs/055, protocol.md, Tracing): the correlation id of the
statement it serves - duckdb-acl's `TRACE '<id>'` (acl spec 069), a node's `CREATE USER` (acl spec 204). The
service keeps a well-formed one in its audit event as `correlation_id`, beside `trace_id`, and in the request log
line, so a statement can be found here by the id its user gave it, sampled trace or not.

## Problem

The audit joins tresor's by `trace_id` only. Most of a node's own calls arrive under an unsampled trace that acl
minted (spec 204); a user who ran a statement under `TRACE '<id>'` knows that id, not the trace's. The protocol
defined no other trace header ("No other trace header (tracestate, baggage) is defined").

## Design

- **The header.** `X-Correlation-Id`, optional, on any request. Well formed: 1-128 characters of
  `[A-Za-z0-9._:-]`. Anything else - empty, longer, another character - is ignored: never an error, never
  logged or audited as it came (as a malformed `traceparent`). The first value is read.
- **The audit.** Every event of the request carries `correlation_id` (JSON) and `tresor.correlation_id` (the OTLP
  record), set where the trace ids are (`emit`), at every audit level that keeps the event.
- **The request log.** `correlation_id=<id>` on the request line, after `trace_id`.
- **CORS.** `X-Correlation-Id` among the request headers a page's preflight is allowed (protocol.md's list).
- **Spans.** Unchanged: no attribute - the audit and the log are where it is looked up.
- **Trust.** For correlation only: nothing is decided, granted or refused by it.

Protocol: tresor specs/055 adds the header to protocol.md (Tracing, and the CORS list) first; this lands after
it, with the conformance pin moved to that commit (tresor 1c0a9f4, tresor#109).

## Enforcement & security

- A caller chooses the id: it is not an identity and not evidence of anything; the audit's principal and trace
  stay what they were.
- Its shape keeps log injection out: no spaces, quotes, newlines, `=` or non-ASCII; at most 128 bytes.
- Across a version mismatch: an older service ignores the header (its preflight does not allow it - a browser
  sends no such request; DuckDB is no browser).

## Testing

- `internal/api` (`TestCorrelationID`): a write with a well-formed id and a trace - the event has both, the log
  line the id; malformed ids (a space, a slash, a quote, 129 characters, non-ASCII, a semicolon) are no error
  and appear nowhere; 128 characters kept. The preflight allows the header (`TestCORS`).
- `internal/audit`: the OTLP record's `tresor.correlation_id`, and none without one.
- tresor's conformance suite on every store, at the pin of tresor specs/055.

## Alternatives considered

- **W3C `baggage`.** A general key-value carrier, larger to parse and bound; the protocol defines none and
  tresor's extension sends none.
- **A span attribute.** Spans exist only under a sampled trace - the case this does not need.

## Follow-ups

None.
