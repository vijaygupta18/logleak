# Contributing

Issues and pull requests are welcome, especially new Indian identifier formats, false positives
from real-world logs (with the values replaced), and new log sources.

## Development

```bash
go test ./...                                   # unit, engine (Python/Ruby) and end-to-end tests
go run ./examples/gen -out examples/sample-logs  # regenerate the synthetic sample logs
go run ./cmd/logleak scan examples/sample-logs
```

- Never commit real personal data. Test values must be generated (see `examples/gen`) or well-known
  test numbers such as `4111 1111 1111 1111`.
- A new detector needs a validator (checksum, allow-list or key) and tests for both a match and the
  closest non-match.
- A change to redaction patterns must keep `internal/rules` tests passing in all engines.
- Run `gofmt -l .` before committing; CI fails on unformatted code.
