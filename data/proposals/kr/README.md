# KR data proposal (not shipped data)

`helplines.proposed.json` is a **proposal**, not registry data.

## Status

| Item | Value |
|---|---|
| Country | KR |
| Records | 5 (`109`, `1388`, `1366`, `1577-0199`, `1588-9191`) |
| Verification | official operator/government pages checked on 2026-12-05 |
| Dial test | **not performed** (deliberate) |
| Upstream PR | on hold |

`verified_at` in each record is the date the operator's pages were read. It is **not** a
date on which the number was dialled. Upstream `CONTRIBUTING.md` and
`docs/operations/data-quality.md` ask for a personally dialled date, so submitting this
file as-is would misstate the verification and is not done.

## Why it lives outside `data/countries/`

- `npm run validate`, the MCP registry loader and the release builder read
  `data/countries/<cc>/helplines.json` only; this directory is invisible to them.
- The record schema sets `additionalProperties: false` and this file carries
  `verification_status` / `dial_tested` metadata, so moving it into place without cleanup
  fails validation on purpose — the barrier is the reminder.

## Why no dial test

A crisis line is a live service. Calling it to "check the number works" takes a place in a
queue that a person in crisis may need, and the operator cannot tell the two calls apart.
A dial test is therefore a human decision with a quiet moment chosen for it, not a
side-effect of writing code. Until then the records stay source-verified only.

If the decision is made to dial, record the date and time of each call in the PR body and
update `verified_at` to that date; also keep the official source URL next to it.

## Content notes that reviewers will ask about

- `free` follows "does the caller pay": `1366` is officially marked 유료, and `1577-0199`
  and `1588-9191` are free to counsel but cost the call — all three are `free: false` with
  the reason in the description.
- `1588-9191` belongs to a social-welfare foundation with Christian origins. Please read
  `docs/safety/SAFETY.md` (no proselytising) and state the non-religious, confidential
  counselling basis in the PR body.
- Short codes are written `+82109` style, matching upstream's `+44116123` convention, with
  `tags: ["domestic-only"]` and a `website` so a caller abroad can use the web channel.
- `109` is described as Ministry of Health and Welfare policy with the Korea Foundation for
  Suicide Prevention operating it; the upstream "consolidated from nine separate helplines"
  sentence is wrong — only the suicide-prevention numbers (1393 and others) were merged.
