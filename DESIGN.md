# logleak — design (v0.1)

## Problem

Most Indian companies have years of application logs sitting in Elasticsearch,
OpenSearch, S3 or on disk. Those logs routinely contain personal data: phone
numbers in request dumps, Aadhaar numbers in KYC error messages, card numbers in
payment debug lines, UPI IDs in notification payloads. The DPDP Act makes the
company accountable for that data, but nobody knows **where** it is, **how much**
of it there is, or **which service** is writing it.

Generic secret / PII scanners are built around US formats (SSN, US phones) and
match on regex alone, so on Indian data they are both blind and noisy.

## Goal

Answer three questions, safely, in minutes:

1. **What** personal data is in our logs? (type, volume, number of distinct people)
2. **Where** does it come from? (service → field → since when)
3. **How** do we stop it? (ready-to-paste redaction rules for the log pipeline)

## Non-goals (v0.1)

- Deleting or rewriting stored logs. logleak is strictly read-only.
- Detecting names, addresses, free-text health data (needs NER; later).
- Being a DLP product. It is an audit + fix-at-source tool.

## Detection

Each detector is a cheap regex **plus a validator**, run in priority order so a
span is only claimed once (a GSTIN is not also reported as a PAN; `91XXXXXXXXXX`
is a phone, not an Aadhaar).

| Type | Pattern | Validator | Confidence |
|---|---|---|---|
| Aadhaar | 12 digits, first 2–9, optional `-`/space groups | Verhoeff checksum | high if formatted or field hint, else medium |
| Card (PAN-card-not-tax) | 13–19 digits | Luhn + known IIN ranges (Visa, MC, RuPay, Amex, Diners, JCB) | high |
| PAN (tax) | `AAAAA9999A`, 4th char = holder type | holder-type letter set | high |
| GSTIN | 15 chars | mod-36 checksum | high |
| Phone | `+91`/`91`/`0` + `[6-9]` + 9 digits | rejects repeated/sequential digits | high with prefix or field hint, else medium |
| UPI ID | `handle@psp` | PSP handle allow-list | high |
| Email | RFC-ish | — | high |
| Bank account, passport | digits / `A1234567` | **only** when the field name says so | high |

Every candidate that matches a pattern but fails validation is counted as
**rejected**, so the report shows how much noise was filtered out.

### Field attribution

- JSON logs are flattened (`customer.phone`, `items[].card`); JSON embedded in a
  string field (`message: "{...}"`) is parsed one level deep.
- Plain-text logs: the nearest `key=` / `key:` before a match becomes the field
  (`message:phone`).
- Service: first of `service`, `service.name`, `app`, `kubernetes.labels.app`,
  `container_name`; otherwise the file or index name with dates stripped.

## Safety

- **Read-only.** Files are opened read-only; Elasticsearch is read with the
  scroll API only.
- **Raw values never leave the process.** Reports contain masked samples
  (`XXXXXXXX4821`) and 64-bit hashes for distinct counts, nothing else.
- **Bounded load.** `--limit` caps documents per source; scroll pages are small.

## Output

- Terminal table, Markdown (for a ticket / audit), JSON (for CI and dashboards).
- Sorted by severity (critical: Aadhaar, card, bank account, passport), then by
  distinct values — i.e. "how many people are exposed".
- `--fail-on high` exits non-zero, so it can gate CI on sample logs.

## Fix at source

`--rules otel|vector` emits redaction config **for only the types and fields
that were actually found**:

- OpenTelemetry Collector `transform` processor (OTTL `replace_pattern`,
  `replace_all_patterns`, `set` for field-gated types).
- Vector `remap` transform (VRL `replace`).

Pipeline rules are regex-only (no checksums), so they are intentionally a bit
broader than the scanner: it is better to over-mask a log line than to leak.

## Roadmap

1. S3 / GCS (sampled object reads), Loki, CloudWatch Logs.
2. HTML report with per-service drill-down and trend across runs.
3. Language-level redaction middlewares (Go `slog`, Python `logging`, Node `pino`)
   generated from the same detector set.
4. Names / addresses via a small local NER model, opt-in.
