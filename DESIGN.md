# logleak — design

## Problem

Most Indian companies have months of application logs sitting in Elasticsearch, OpenSearch, S3,
CloudWatch, Loki or on disk. Those logs routinely contain personal data: phone numbers in request
dumps, Aadhaar numbers in KYC error messages, card numbers and CVVs in payment debug lines, UPI IDs
in notification payloads, names and dates of birth in structured fields. The DPDP Act makes the
company accountable for that data, but nobody knows **where** it is, **how much** of it there is,
or **which service** is writing it.

Generic secret and PII scanners are built around US formats (SSN, US phones) and match on regex
alone, so on Indian data they are both blind and noisy.

## Goals

Answer three questions, safely, in minutes:

1. **What** personal data is in our logs? (type, volume, distinct values ≈ people affected)
2. **Where** does it come from? (service → field → first and last seen)
3. **How** do we stop it? (pipeline redaction config and an in-process library)

## Non-goals

- Deleting or rewriting stored logs. logleak is strictly read-only.
- Free-text names, addresses and health data without a key (that needs NER).
- Being a DLP product. It is an audit tool and a fix-at-source tool.

## Architecture

```
sources ──► scanner ──► detector ──► findings ──► policy ──► report / rules
files        JSON flatten   validated     (service,      ignore    text, md, json, html
stdin        text keys      patterns      field, type)   baseline  otel, vector, logstash, python
ES, S3       service/time   keyed types                              redact (Go library)
CloudWatch   attribution    context
Loki
```

- `internal/source`: read-only readers. Each file, S3 object or remote source is one job on a
  shared worker pool. Every worker has its own scanner, and they are merged at the end.
- `internal/scan`: parses JSON lines, including JSON embedded in string fields, and flattens them to
  `field.path → value`. In text it infers the key before a match (`pan=…` becomes field `pan`).
  It attributes service and timestamp and aggregates hits, distinct hashes, and first and last seen.
- `internal/detect`: detection, described below.
- `internal/policy`: ignore globs (`service:field:type`) and baselines from previous JSON reports.
- `internal/report`, `internal/rules`: outputs.
- `redact`: the public Go library, built on the same patterns as `--rules`.

## Detection

Three layers, in this order. A span of text is only ever claimed once.

1. **Whole value under a sensitive key.** If the field itself names the data (`customer_name`,
   `payer.name`, `dob`, `cvv`, `account_number`, `epic_no`, `passport_no`, `dl_no`), the whole value
   is validated against that type's shape. The parent object adds context: `payer.name` is a person,
   `product.name` is not.
2. **key=value pairs inside text.** The same keys found in free text (`name="Ravi Kumar"`,
   `dob=1990-04-12`, `'cvv': '123'`), with quoted, unquoted and multi-word values.
3. **Patterns with validators.**

| Type | Pattern | Validator |
|---|---|---|
| Card | 13–19 digits | Luhn + issuer ranges |
| Aadhaar | 12 digits, first 2–9 | Verhoeff checksum |
| GSTIN | 15 chars | mod-36 checksum, state code |
| PAN | `AAAAA9999A` | holder-type letter |
| Driving licence | `SS RR YYYY NNNNNNN` | state / UT code |
| Email | RFC-ish | — |
| UPI ID | `handle@psp` | PSP allow-list (not an email: no `.tld`) |
| Phone | `+91`/`91`/`0` + `[6-9]` + 9 digits | rejects repeated and sequential placeholders |
| IP (opt-in) | IPv4 | public ranges only |

Candidates that match a pattern but fail validation are counted as **rejected**, so the report
shows how much noise was filtered out.

### Confidence

Each match gets a base confidence, which context then adjusts:

- Numbers under ID-like keys (`request_id`, `trace`, `order_id`, `txn`, `ts` …) or inside URL paths
  drop to **low**.
- A bare 12-digit number is only reported as Aadhaar (**high**) when the field, a nearby key or a
  nearby word says `aadhaar` / `uid`. Otherwise it is **low**, because 1 in 10 random 12-digit IDs
  pass Verhoeff.
- Phones and driving licences rise to **high** with a matching key or nearby word.

Low-confidence findings are hidden by default and counted in the report (`--min-confidence low` shows them).

### Performance

One pass over each string computes cheap features: longest digit run, digit runs with separators,
`@`, `=`/`:`, dots, letters. Each detector declares what it needs, so most regexes never run.
The key regex only runs when the line contains one of the key words. This costs about 3 µs per
line per core on typical log lines.

## Safety

- **Read-only.** Files are opened read-only. Elasticsearch uses `_search` with scroll, S3 uses
  `ListObjectsV2` and `GetObject`, CloudWatch uses `DescribeLogGroups` and `FilterLogEvents`, and Loki
  uses `query_range`. Tests assert that only these calls are made.
- **Raw values never leave the process.** Reports contain masked samples and 64-bit FNV hashes
  for distinct counts.
- **Bounded.** `--limit` caps lines per file or documents per source, `--since` bounds time, and
  `--s3-max-objects` samples a prefix evenly instead of reading all of it.

## Fix at source

`--rules` emits config **only for the types and fields that were found**:

- **OpenTelemetry Collector** `transform` processor: `replace_pattern`, `replace_all_patterns`, `set`.
  `$` is written as `$$` because of the Collector's env interpolation.
- **Vector** `remap`: VRL `replace`.
- **Logstash** `mutate { gsub }`: quotes are written as `\x22` and `\x27`, because Logstash strings
  do not support escapes by default.
- **Python**: `redact()` and a `logging.Filter`.

The same patterns are tested in Go (RE2), Python and Ruby (Onigmo). Pipeline rules have no
checksums, so they are deliberately broader than the scanner.

## CI

`--format json` gives a baseline. `--baseline` marks new findings and makes `--fail-on` count only
new ones, so a team can turn the check on without fixing every existing leak first. A GitHub
Action wraps the release binary.

## Limitations

- Names, dates of birth, CVVs, voter IDs, passports and bank accounts are only found under a key
  that names them. A name in a free-text sentence is not found.
- Addresses are not detected. IPv6 is not detected.
- Distinct counts are capped at 200,000 per finding (shown as `200,000+`).
- The GitHub Action supports Linux and macOS runners.
