# Security Policy

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Report it in one of these
ways:

- Use
  [GitHub private vulnerability reporting](https://github.com/oschwald/maxminddb-rust/security/advisories/new).
- Send an email to Gregory Oschwald at oschwald@gmail.com.

Include the version, the enabled features, the function that you called, and
a database or a program that reproduces the problem.

## Supported versions

Security fixes go into the latest release.

## Scope

An application can open a database from a source that it does not trust. A
database that causes undefined behavior, a crash, a hang, or unbounded memory
use is a security problem, unless the documentation says that the caller must
prevent it. The [threat model](.oss-scanner/threat_model.md) has the full
scope and the severity ratings.
