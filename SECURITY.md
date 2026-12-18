# Security

logleak is designed to be pointed at production logs:

- It only reads. Every source uses read-only APIs, and tests check that no other calls are made.
- It never writes raw personal data. Reports contain masked samples and hashes only.
- It does not send data anywhere. There is no telemetry.

If you find a way to make logleak write raw values to its output, modify data at a source, or
otherwise break these guarantees, please report it privately through
[GitHub security advisories](https://github.com/vijaygupta18/logleak/security/advisories/new)
rather than in a public issue.
