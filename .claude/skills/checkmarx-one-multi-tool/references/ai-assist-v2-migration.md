# AI Assist v2 migration — triage and remediation (spec)

Status: **built in v3.59.0 (best-effort pre-check included); live-tested 2026-12-12** (see "Live test results",
which overrides the spec-derived sections where they disagree). Written from the
2026-12-11 API spec (`spec/cxone_openapi.json`) and `scripts/ai_assist.py` as of
v3.58.1.

## Why

- `POST /api/ai-triage/triage` (v1), which `ai-assist triage` calls, is marked
  **deprecated** and "replaced with `POST /v2/triage`". It still works today.
- `POST /api/remediation/remediate`, which `ai-assist remediate` calls, is **not**
  deprecated, but a v2 sibling exists with the same request shape as triage v2.
- Both v2 families add a free **`/check`** pre-flight that answers "would this be
  allowed?" without creating work or reserving credits.

The migration is driven by the triage deprecation. Remediation moves in the same
release only because the two share request-building code; it could stay on v1.

## Endpoint map

| Purpose | Today (v1) | v2 | Spec source |
|---|---|---|---|
| Start triage | `POST /api/ai-triage/triage` (deprecated) | `POST /api/ai-triage/v2/triage` | overlay |
| Pre-check triage | none | `POST /api/ai-triage/v2/triage/check` | live |
| Read triage verdict | `GET /api/ai-triage/v2/triage/{project_id}/{group_id}`, falling back to v1 | unchanged (already v2) | both |
| Triage lifecycle | per-group GET polling | `POST /api/ai-triage/triage/{project_id}/status` (bulk, by group id) | live |
| Start remediation | `POST /api/remediation/remediate` | `POST /api/remediation/v2/remediate` | overlay |
| Pre-check remediation | none | `POST /api/remediation/v2/remediate/check` | live |
| Remediation progress | none (poll details per result) | `GET /api/remediation/remediation-jobs/{remediation_job_id}` | live |
| Read remediation | `GET /api/remediation/remediation-details/{scan_id}/{result_id}` | unchanged | both |

"Overlay" means the route comes from the Docs Mirror's hand-written overlay, not
the live catalog, so its schema is the least trustworthy part of this spec.

## Request shape change (both families)

v1 is one scan per request:

```json
{"scanID": "<scan>", "projectID": "<project>",
 "buckets": [{"scannerType": "sast", "resultIDs": ["<alternateId>", "..."]}]}
```

v2 is a list of per-scan selections under one project (and optionally one
application for triage):

```json
{"projectID": "<project>", "applicationID": "<optional, triage only>",
 "selection": [{"scanID": "<scan>", "scannerType": "sast", "resultIDs": ["..."]}]}
```

`resultIDs` are still the `alternateId` values. Our `FindingRef` already carries
scan id, engine and result id, so building `selection` is a regrouping of
`buckets_from(refs)` by `(scan_id, engine)`.

**Open:** v1 accepts `force: true` (our `--force`, re-run an identical triage).
The v2 schema does not list `force`. Unknown whether it is accepted, ignored, or
rejected (422).

## Responses

**Triage v2, 202:** `triageJobId`, `expectedTotal`, `expectedGroups`, `published`,
`status`, and per-selection `{scanID, scannerType, triageId, groups, published,
adopted}`. `adopted` appears to count results that joined an already-running
triage (v1's `published:false` duplicate case, now per selection).

**Remediation v2, 202:** `remediationJobId`, `expectedTotal`, `published`,
`status`, and per-selection `{scanID, scannerType, published, adopted}`.

**Check (both), 200:** `{requestId, decision: ALLOW|DENY|UNAVAILABLE, reasonCodes[],
action}`. Constraints from the spec:

- **Exactly one distinct result per check** (400 otherwise). It is a per-finding
  probe, not a batch quote.
- 403 can mean "preflight rollout disabled" — the check may simply not be enabled
  on a tenant. Treat 403/503 as "no answer", never as a block.
- No credit amount is returned. It does not replace our credit estimate.

**Remediation job status, 200:** `status: RUNNING|COMPLETED|FAILED`, `percentage`,
`progress {totalVulnerabilities, completed, success[], failed[], cancelled[]}`,
`resultIdsByState`, `stateCounts`.

**Triage bulk status, 200:** `{queued[], inProgress[], succeeded[], failed[],
cancelled[]}` of group ids. There is no GET-by-`triageJobId` in the spec, so
triage progress is still tracked by group.

## Proposed behavior

### `ai-assist triage`

1. Select findings exactly as today (`_select`).
2. **Pre-check (new, free):** call `/v2/triage/check` on the first selected finding.
   - `ALLOW`: continue.
   - `DENY`: stop before spending, print `reasonCodes`. This is where the
     "source code no longer available" failure from November should surface.
   - `UNAVAILABLE`, 403, 503: log "pre-check unavailable" and continue.
   - `--no-check` skips it.
   One check, not one per finding: it costs a round trip each and only probes one
   result. `--check-all` can run it per finding for small selections.
3. Credit pre-flight and dry-run output unchanged; the dry-run prints the v2 body
   and the check verdict (the check is read-only, so it runs in dry-run too).
4. POST v2. Log `triageJobId`, `expectedGroups`, and any `adopted` counts as
   "already in flight".
5. `--wait`: poll `POST /triage/{project_id}/status` with all group ids in one call
   until none are queued or in progress, then read each verdict with the existing
   v2 GET. Replaces one GET loop per group.
6. Fallback: if v2 POST returns 404 or 405, log once and retry on v1. Remove the
   fallback when v1 is gone.

### `ai-assist remediate`

Same steps 1–4 with the remediation endpoints. For `--wait`, poll
`remediation-jobs/{remediationJobId}` until `COMPLETED` or `FAILED`, print
`percentage` while running, then read details per result as today. If the 202
carries no `remediationJobId` (the schema leaves its type open), fall back to
today's per-result polling.

### `ai-assist check` (new, optional)

`ai-assist check --project P --result-ids X [--remediation]` runs only the
pre-check and prints the decision. Useful for diagnosing why an action would be
refused, at no cost.

### Unchanged

`find`, `triage-status`, `remediation-details`, `credits`, `discard`, the selection
flags, `--limit`, and the credit reporting.

## Code changes (`scripts/ai_assist.py`)

- `selection_from(refs)`: group refs by `(scan_id, engine)` into the v2 list.
- `_precheck(kind, ref) -> (decision, reasons) | None`.
- `triage()` / `remediate()`: build v2 bodies, call `_precheck`, POST v2, v1
  fallback on 404/405.
- `_wait_triage()`: use bulk status, then the existing reads.
- `_wait_remediation_job(job_id)`: new, using `remediation-jobs`.
- CLI: `--no-check`, `--check-all`, and the `check` subcommand.
- Docs: SKILL.md capabilities row, README command index, `cxone-api.md` AI Assist
  section, `planned-features.md` Completed entry.
- `validate_spec.py --strict` must stay clean (all v2 routes are in the spec).

Estimated size: about 150–200 changed lines. Minor version (new subcommand and
flags).

## Live test results — 2026-12-12

Run on CPP Goat (manual project), scan `a68baf95`, three Medium SAST findings in
separate similarity groups. Cost: **5 credits** (2 triage + 3 remediation). The
tenant balance went from 25 to 20 available.

| # | Test | Result |
|---|---|---|
| 1 | Triage check, 1 result | **403**: `Feature flag 'AI_TR_ACCESS_CONTROL_ENABLED' is disabled for tenant` |
| 1b | Triage check, 2 results | 403, same flag (the one-result rule was never reached) |
| 6 | Triage check, bogus result id | 403, same flag |
| 5a | Remediation check | **403**: `AI action preflight is not enabled` |
| 2 | Triage v2, 2 results | **202** `status: accepted`, `published: true`, `triageJobId`, `expectedTotal: 2`, `expectedGroups: 2`, selection `published: 2, adopted: 0, groups: 2, triageId` |
| 3 | Same request again | 202 `published: false`, **`triageJobId: null`**, selection `published: 0, adopted: 2`; no credits spent |
| 4 | Same request with `force: true` | Identical to #3. `force` is **silently ignored**: no error and no re-run |
| 2b | Bulk status with the results' `groupId` field | 200 with **every bucket empty**: unknown ids are not an error |
| 2b' | Bulk status with `FindingRef.group_id` (the hash form) | 200 `succeeded: [both]` |
| 2c | Verdicts via `ai-assist triage-status` (existing code) | Both CONFIRMED / ATTACKABLE, confidence 95, written about 20 s after submit |
| 5b | Remediation v2, 1 result | **202** `accepted`, `published: true`, `remediationJobId` (string UUID), `expectedTotal: 1` |
| 5c | Remediation job polling | `RUNNING` at 0% for about 2.5 minutes, then `COMPLETED` 100% with `progress.success: [resultId]` |
| 5d | Remediation details (existing read) | 200, full output. `autoPr.status: unavailable` ("missing or invalid repo_id": the project is not SCM-linked) |

What this changes in the design:

- **The pre-check is not usable on this tenant.** Both checks are behind a rollout
  flag. Build it as best-effort, treating 403 as "unavailable" and logging that once,
  or leave it out of 3.59.0 and add it when a tenant has it on. It did **not** provide
  the early "source code missing" warning this time.
- **`--force` has no v2 equivalent.** Keep `--force` on the v1 path only, and say so
  in `--help`. Under v2 a duplicate is reported as "adopted N" with no spend.
- **A duplicate returns `triageJobId: null`.** The output must handle that, and
  read `adopted` to say "already in flight or done".
- **Bulk status needs the right group id.** The results API's `groupId` (numeric)
  returns all-empty buckets, which is indistinguishable from "nothing to do". Use
  `FindingRef.group_id`, and treat an id that appears in no bucket as unknown,
  never as finished (same trap as the 404-on-wrong-group read).
- **The remediation job endpoint works** and gives a real progress signal. Use it
  for `--wait`.
- **Request and response shapes match the spec**, including the overlay-sourced
  POST routes. The `remediationJobId` type is a string.
- **The credit balance is low:** 20 available after this test. A larger triage
  run would hit HTTP 402.

## Live test plan

On a small project we own (CPP Goat), with Confirmed SAST findings and the tenant's
source retention at `keepAllSourceCode`:

1. `check` on one finding: record the real decision and `reasonCodes`.
2. Triage v2 on 2 findings in different similarity groups, `--wait`: confirm
   `triageJobId`, `expectedGroups`, bulk status buckets, and verdicts readable.
   About 2 credits.
3. Re-submit the same 2: confirm `adopted` (or `published:false`) and no new spend.
4. Send `force: true` on v2: record accept, ignore, or 422.
5. Remediation v2 on 1 finding, `--wait`: confirm `remediationJobId`, job status
   progression, and details readable. About 3 credits.
6. Check with a deliberately bad case (a result id from another project): record
   the DENY or 400 shape.
7. Temporarily set source retention to `deleteAllSourceCode` on a test tenant only
   if one is available, to see whether check returns DENY for missing source.
   Skip on the shared tenant.

Total expected spend: under 10 credits.

## Risks and unknowns

- Overlay-sourced v2 POST schemas may be wrong; the live test is the real spec.
- `force` support on v2 is unknown.
- The check endpoint may be disabled per tenant (rollout flag); the design never
  depends on it.
- `remediationJobId` type is unspecified in the schema.
- No published removal date for v1 triage; the fallback keeps us working either way.

## Recommendation

Build triage and remediation together, behind the v1 fallback, after the live test
confirms steps 2, 4 and 5. If the test shows `force` is unsupported, keep `--force`
on the v1 path only and say so in `--help`.
