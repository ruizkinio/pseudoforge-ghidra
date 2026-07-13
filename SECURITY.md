# Security Policy

## Supported versions

Until a public release history is established, security fixes are evaluated for
the latest code in this repository. The recorded runtime baseline is listed in
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md); compatibility is separate from a
promise of security support.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting feature for this repository
if it is enabled. If it is not enabled, contact repository owner
[`ruizkinio`](https://github.com/ruizkinio) through a private channel shown on
their GitHub profile. Do not open a public issue containing an unpatched exploit,
secret, or sensitive sample.

Include:

- the affected revision and environment;
- a concise impact description;
- reproduction steps or a minimal proof of concept;
- whether opening a crafted Ghidra project, program, `.forge` file, profile, or
  rule pack is required;
- any suggested mitigation; and
- whether the report may be credited publicly.

Do not send proprietary binaries, credentials, or personal data. A synthetic or
freely redistributable reproducer is preferred.

The maintainer will try to acknowledge a complete report, assess it, and
coordinate disclosure, but no response-time or fix-time guarantee is currently
published. Reporters should allow reasonable time for investigation before
public disclosure.

## Scope

Relevant reports include unsafe program-database writes, command or argument
injection across the Java/Python boundary, traversal or overwrite through
artifact paths, secret exposure, and vulnerabilities caused by parsing
untrusted project inputs.

Vulnerabilities in upstream PseudoForge should also be reported to its author
through the process published by
[`kernullist/PseudoForge`](https://github.com/kernullist/PseudoForge).
Vulnerabilities in Ghidra belong with the
[`NationalSecurityAgency/ghidra`](https://github.com/NationalSecurityAgency/ghidra)
project. Please avoid filing the same report publicly in multiple places before
maintainers can coordinate.
