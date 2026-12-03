# ADR-0012: Credential-derived scope for the scan history and aggregate statistics

| | |
|---|---|
| Status | Proposed |
| Date | 2026-11-29 |
| Deciders | Khalil, Jawed, Yosr and integration QA |

## Context

The cloud API stores one row per scan event, with the owner taken from the validated
credential (ADR-0011, SCRUM-45). So far the only read endpoint returned a single event by id.

The dashboard needs two more views: the scan history of an employee, page by page, and the
aggregate statistics over the authorized records. Both views must not become a way to read
somebody else's records, and neither may widen the scope of the caller.

Constraints:

- The owner of a record is always the employee of the token. It is never taken from the
  request. `employee_id` is a forbidden body field on writes.
- Document text, filenames, paths, snippets and matched values must never be stored or
  returned (ADR-0006). The `scan_events` table may never grow a column that could hold them.
- The single-event endpoint `GET /api/v1/scans/<event_id>` must keep its current contract.

## Decision

- We will add `GET /api/v1/scans`, the paginated history, and `GET /api/v1/stats`, the
  aggregate statistics.
- The scope of a read is always derived from the authenticated credential. A client-supplied
  `employee_id` is only a requested scope: it never widens what the caller may read.
- A caller without `scan:read:all` is restricted to their own records. Asking for another
  employee is refused with `403`, not silently narrowed to the caller's own records, so a
  client bug is visible instead of hidden behind an empty result.
- A new permission `scan:stats:read` grants the aggregate statistics to `security_officer`
  and `admin`. An `employee` gets `403` on `/stats` and uses the history endpoint instead.
- The history is ordered by `(event_timestamp DESC, event_id DESC)`, so paging is stable when
  several events share a timestamp.
- The date filter uses an inclusive `from` and an exclusive `to`, so consecutive windows
  never overlap and never skip a record.
- The statistics return numbers only: the number of scans, the summed counts per finding type
  and the number of scans per classification and per risk. Records without a risk are counted
  as `unrated`; a risk is never invented for them.
- Unattributed historic rows (`employee_id IS NULL`) stay visible only to callers that may read
  all records.
- The new indexes are added by migration `002_stats_history_indexes.sql`. No column is added,
  so the privacy invariant of the table stays intact.

## Alternatives considered

- **Let every role read the statistics.** A per-employee aggregate reveals little, but the
  aggregate over a whole tenant is an operational view. Keeping it behind an explicit
  permission makes the privileged view auditable.
- **Ignore a forbidden `employee_id` and answer with the caller's own records.** The caller
  would receive `200` with a different scope than requested, which hides client mistakes and
  makes the isolation rule invisible in the response. `403` is explicit.
- **Page with a cursor instead of an offset.** A cursor is more stable under concurrent
  writes, but the volume of one employee's history does not justify it yet. The composite
  ordering keeps offset paging deterministic for a stable dataset.
- **Return the raw risk distribution as a list of records.** Aggregate numbers expose less
  than individual rows and stay within the approved metadata.

## Consequences

- **(+)** The dashboard can show an employee's history and the security team can see the
  totals without a new storage path.
- **(+)** Ownership stays server-side: a caller cannot read a record of another employee by
  asking for it.
- **(+)** The existing single-event endpoint and the write endpoint are unchanged.
- **(−)** An employee cannot read their own aggregate statistics, only their own history.
- **(−)** Offset paging repeats or skips records if new events arrive between two pages.
