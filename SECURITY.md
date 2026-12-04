# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the maintainers
via the repository's security advisory feature. Do not open a public
issue for a live secret-leak vulnerability and never include real
credentials in a report — use fake example values.

## Supported versions

Only the latest release is supported.

## Scope notes

LogShield's own error messages never contain user log values. If you
find a path where a secret reaches a handler unredacted, that is a
security bug — please report it with a minimal fake-data reproducer.
See `docs/security.md` for the threat model and known limitations.
