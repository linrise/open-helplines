# open-helplines-triage (local scaffold)

A **local-only** companion tool for people who take crisis-counselling notes: it reads the
note formats operators actually receive, keeps every value it cannot classify, stores the
result encrypted under a key the tool never puts on disk next to the data, and shows the
emergency numbers that a human can press. It does not counsel, diagnose, score, dial or
send anything.

Status: scaffold (v0.1). This package is new code in this fork; it does not touch the
registry schema, the TypeScript packages or the published data.

---

## What it guarantees, and how it is proven

| Requirement | Mechanism | Test |
|---|---|---|
| Listens only on `127.0.0.1` | config refuses anything else while LAN is off; the bound socket address is re-read after `bind()` and a non-loopback address aborts startup | `tests/test_server.py::test_binds_loopback_only`, `::test_wildcard_bind_is_refused_by_verify_bind` |
| Nothing leaves the machine | in-process socket/DNS guard installed before serving; the only HTTP client has an empty allowlist; startup runs three real probes and prints `외부 전송: 차단됨(검증 3/3)` | `tests/test_netguard.py` |
| Loopback is not "trusted" | per-process random token in a custom header, `Host` allow-list, `Origin`/`Sec-Fetch-Site` checks, POST-only state changes, `no-store` | `tests/test_server.py` |
| Notes are encrypted at rest | per-case DEK wrapped by a keystore KEK (AES-256-GCM, counter nonces, AAD binds case + field), field-level encryption in SQLite, blobs encrypted with their own wrapped DEK | `tests/test_crypto.py`, `test_store.py`, `test_pipeline.py` |
| Deletion is real on SSD | deleting a case deletes the only copy of its wrapped DEK (crypto-shredding) | `tests/test_store.py::test_crypto_shred_removes_the_only_key_copy` |
| Logs never carry note text | whitelist logger (pattern or number per field), HMAC-SHA256 reference instead of text, exception hooks that never touch messages | `tests/test_logsafe.py`, `test_pipeline.py::test_end_to_end_leaves_no_plaintext_in_log_or_db` |
| No field is lost | original bytes kept byte-for-byte (encrypted), unknown labels go to `extra` with a JSON Pointer / cell address, duplicates kept | `tests/test_pipeline.py::test_unmapped_values_are_all_kept`, `test_parser_*.py` |
| Legacy `.hwp` does not become a liability | `FORMAT_CONVERT_REQUIRED` with Korean guidance; pyhwp is neither a dependency nor imported | `tests/test_parser_office.py::test_hwp_is_answered_with_conversion_guidance`, `test_static.py::test_no_unmaintained_hwp_parser` |

## Supported formats

| Format | Parser | Notes |
|---|---|---|
| `.txt`, `.md` | built-in | `라벨: 값` lines mapped, free text kept |
| `.csv` | built-in + `csv.Sniffer` | UTF-8/CP949/EUC-KR, header detection, every cell positioned |
| `.docx` | python-docx | paragraphs + tables (never macros/links) |
| `.xlsx` | openpyxl (read-only, values) | no formula evaluation; numbers keep their type in `extra` |
| `.pdf` | pdfminer.six | text layer only; encrypted PDFs are reported, scans warn |
| `.hwpx` | zipfile + lxml | DTD/entity refusal, zip limits, tables |
| `.hwp` | none (by design) | answered with a conversion request; original quarantined |
| `.doc/.xls` (OLE) | none | conversion request |

The extension is never trusted: a DOCX named `.txt` is parsed as DOCX, and text named
`.docx` is parsed as text.

## Run

```bash
cd packages/local-triage
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'

# 1. all tunables live in config/triage.toml; .env / TRIAGE_* override them
python -m open_helplines_triage --config config/triage.toml --init-key
python -m open_helplines_triage --config config/triage.toml --selfcheck

# 2. ingest files without serving (prints one JSON result per file)
python -m open_helplines_triage --config config/triage.toml --ingest note.docx note.pdf

# 3. serve the loopback API (token is written to <data_dir>/api-token, mode 600)
python -m open_helplines_triage --config config/triage.toml
```

API (all responses JSON, `Cache-Control: no-store`):

| Route | Method | Auth | Purpose |
|---|---|---|---|
| `/api/v1/health` | GET | none | bind address, egress self-check, LAN state, store counts |
| `/api/v1/safety` | GET | none | fixed 109 / 119 / 112 banner with operators |
| `/api/v1/cases` | POST | token | store one canonical record |
| `/api/v1/cases/{ref}` | GET | token | read one decrypted case |
| `/api/v1/cases/{ref}/shred` | POST | token | crypto-shred a case |

Required headers: `X-Triage-Token: <token>` on every case route, `Host` must match the
configured names, and `Content-Type: application/json` for bodies.

## Configuration

Every tunable is in [`config/triage.toml`](config/triage.toml) — port, data paths, file
modes, journal mode, key source, nonce layout, parser limits, timeout, decode candidates,
egress allow-list. Code carries no fallback values; a missing key stops the process with
`E_CONFIG_MISSING`. Override with `TRIAGE_<SECTION>__<KEY>` or `.env`
(see [`.env.example`](.env.example)).

The master key is separate from the data directory:

* `key_source = "file"` → 0600 file, refused if group/other bits are set;
* `key_source = "env"` → `TRIAGE_MASTER_KEY` (development only);
* `key_source = "keychain"` → macOS Keychain item via `security` (no key in any file).

## Safety contract

* The tool never hides a failure: encrypted PDFs, oversize input, zip bombs, DTDs, corrupt
  files and timeouts each return a stable code (`E_*`) and keep the original.
* Triage is deterministic first. A model, if ever attached, can only raise the internal
  band; its output is parsed as an enum and a parse failure escalates.
* No auto-dial, auto-SMS, auto-report. The banner lists numbers; a person presses them.
* The public view of a case contains no score and no diagnosis.

## Known limits (read before deploying)

* **FileVault is off on the target machine** (project decision D1). Database fields and
  blobs are encrypted, but the process' memory and swap are not. Compensating controls in
  this package: no core dumps (`RLIMIT_CORE=0`), bounded parser memory, no plaintext logs.
  Disk-level encryption remains the missing half and is recorded as residual risk.
* During a parse, the decrypted input exists for the duration of one worker run in
  `<data_dir>/tmp/parse-*/input.bin` (mode 0600 inside a 0700 directory, deleted in a
  `finally`). A RAM disk is the next step if the machine gets one.
* The in-process egress guard covers this process and its children. A firewall rule for a
  dedicated user and the `sandbox-exec` profile (`parser.sandbox_enabled`) are deployment
  steps; the tests fix the in-process layer.
* OCR for scanned PDFs is out of scope; the tool says so (`W_SCANNED_PDF`) instead of
  pretending the note was read.
* Single user, single machine, Korean UI strings. No multi-user separation.
* The LAN transport is a documented contract only. Setting `lan.enabled = true` makes the
  server refuse to start (`E_LAN_DISABLED`) rather than open a plaintext listener.

## CI

The workflow for this package is [`ci/github-actions-triage.yml`](ci/github-actions-triage.yml).
Copy it to `.github/workflows/triage.yml` when the repository's automation can accept a
workflow file (the GitHub App used here lacks the `workflows` permission).

## Tests

```bash
python -m pytest        # 130 tests, ~14s, no network
```

The suite includes the egress probes, a canary-token leak test across logs/DB/blobs, zip
bomb and path-traversal fixtures, an encrypted PDF, a scanned PDF, an XXE payload in HWPX,
and static checks (no HTTP client outside the guard, no pyhwp, no weak randomness,
no hardcoded port/path/limit, no dialling code).
