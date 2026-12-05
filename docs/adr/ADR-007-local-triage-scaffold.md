# ADR-007 — Local triage scaffold for counselling notes

- **Status**: accepted (scaffold, v0.1)
- **Date**: 2026-12-05
- **Scope**: `packages/local-triage/` only. No schema, data or TypeScript changes.

## Context

People who take crisis-counselling notes keep them in whatever their organisation sends:
DOCX, XLSX, CSV, PDF, HWPX, sometimes an old `.hwp`. Those notes are the most sensitive
data a helper touches, and they must not be uploaded anywhere. A local tool has to answer
four questions honestly: where does it listen, what leaves the machine, what is on disk,
and what happens to a value it does not understand.

The upstream registry is a phone-number directory. It deliberately has no record for 119
or 112 (`docs/safety/SAFETY.md`: call emergency services first, do not look them up), and
its KR record set is thin. A tool that renders the registry therefore needs its own fixed
emergency banner.

## Decisions

| # | Decision | Consequence |
|---|---|---|
| 1 | **Loopback only**, LAN off by default | One interface address, one user. The LAN encryption contract (X25519 + AEAD + pinning, Noise_XX) stays a documented interface until a real need appears. |
| 2 | **In-process egress guard + startup probes** | The tool proves at startup that socket, DNS and HTTP paths are refused, and prints it. Firewall/sandbox layers are deployment steps. |
| 3 | **Field-level AES-256-GCM envelope encryption** | Per-case DEK wrapped by a keystore KEK; AAD binds case and field; blobs get their own wrapped DEK. Deleting a case shreds its key. |
| 4 | **Original bytes kept, unknown fields kept** | Content-addressed encrypted blob store plus `extra` entries with JSON Pointer / cell addresses. An adapter fix can re-parse the original. |
| 5 | **No `.hwp` parser** | pyhwp is AGPLv3-or-later, last released 2020, Python ≤3.8. The tool answers with a conversion request and keeps the original. `.hwpx` is parsed directly (zip + lxml). |
| 6 | **109 fixed with both operators; 119/112 as resolver constants** | `보건복지부` + `한국생명존중희망재단` for 109; 119/112 are never registry lookups, so the banner works with no database, no model, no network. |
| 7 | **No dial test in this work** | Numbers were verified against official pages, not by calling. A crisis line must not be used as a test harness. |
| 8 | **KR data proposal stays a proposal** | `data/proposals/kr/` holds source-verified, not dial-tested records. It is outside `data/countries/`, so `npm run validate` ignores it, and the extra metadata would fail the record schema — a deliberate barrier before an upstream PR. |

## Consequences

- The scaffold is useful without a model. Triage is deterministic; a model may only raise
  the internal band, never lower it, and never speaks to the user.
- FileVault remains the missing half of at-rest protection (project decision D1). The
  package records that residual risk instead of implying full coverage.
- Adding a new form is a profile change (`config/profiles.toml`), not a code change.
- The emergency numbers are compiled in; changing them requires a code review, which is
  the point.

## Alternatives rejected

- **SQLCipher** — solid, but a native dependency with its own build and licence notice;
  field-level AEAD over the stdlib SQLite file gives the same guarantee for this shape of
  data with one well-known primitive.
- **Random per-field nonces** — 96-bit random nonces are fine statistically, but a counter
  under a per-DEK random prefix makes reuse impossible by construction and is easier to
  test.
- **Plaintext blob store** — defeats the point when the disk is not encrypted.
- **Storing the KEK beside the database** — one stolen folder would be enough.
