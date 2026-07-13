# Contributing to PseudoForge for Ghidra

Thank you for helping improve the independent Ghidra port. Contributions should
preserve clear attribution to PseudoForge author kernullist and avoid implying
that this repository is an official upstream project.

## Before opening a change

1. Search existing issues and pull requests for related work.
2. Use an issue first for broad architecture changes, engine-version updates,
   new external dependencies, or changes to persisted `.forge` data.
3. Keep a pull request focused. Do not mix generated binaries, formatting
   sweeps, and behavior changes without a clear reason.
4. Do not include proprietary binaries, private analysis databases, API keys,
   customer data, or copyrighted screenshots you cannot redistribute.

Security vulnerabilities should follow [SECURITY.md](SECURITY.md), not a public
issue.

## Development baseline

The recorded compatibility baseline is Ghidra 12.1.2, Java 21, and CPython 3.10
or later. The current snapshot does not contain a Gradle wrapper or build script.
Do not claim a source build passed unless your pull request documents the exact
build inputs and commands used.

Host-independent worker tests can be run with:

```bash
python3 -m unittest -v tests.test_ghidra_worker
```

For Ghidra-facing changes, report the Ghidra distribution, Java runtime,
operating system, Python version, test program provenance, and whether auto
analysis had completed. Never commit test programs unless their license permits
redistribution.

## Pull request checklist

- Describe the problem and the smallest relevant solution.
- Link related issues.
- State exactly what was tested and what was not tested.
- Add or update tests for changed behavior where practical.
- Update README, compatibility, architecture, or changelog material when public
  behavior changes.
- Preserve upstream license files and attribution.
- Avoid claims such as "full parity," "all versions," or "production ready"
  unless the pull request supplies reproducible evidence.
- Include real screenshots only when they follow `docs/SCREENSHOTS.md`.

## Engine changes

The bundled engine is attributed to PseudoForge 0.1.8 at commit
`414aa57b6585d087b5c8224d20ba916ce767d2c4`. An engine update must identify the
new upstream commit, retain its license, describe local adaptations, and update
the compatibility and verification records. Do not silently mix files from
different upstream revisions.

## Style and scope

Follow surrounding code and documentation conventions. Prefer narrowly scoped,
reviewable changes. Comments should explain non-obvious constraints rather than
repeat the code. Public documentation should distinguish observations from
expectations and tested versions from untested versions.

By participating, you agree to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).
