# Compatibility

This document separates verified combinations from expected or untested ones.
It is not a guarantee that every binary, loader, processor language, compiler,
or Ghidra configuration will produce the same output.

## Verified combinations

The reconstructed source repository was compiled and packaged on 2026-07-13
against both locally available Ghidra distributions:

| Ghidra public distribution | Build result | Runtime result |
| --- | --- | --- |
| 12.0 | `buildExtension` passed | Not rerun from the reconstructed archive |
| 12.0.3 | `buildExtension` passed | Not rerun from the reconstructed archive |

Both builds used Gradle 9.2.1 and Temurin 25 while targeting Java 21 bytecode,
as selected by Ghidra's official external-extension build script.

## Historical verified baseline

The checked-in `docs/VERIFICATION.md` records a test run on 2026-07-12 with:

| Component | Version | Status |
| --- | --- | --- |
| Ghidra public distribution | 12.1.2 | Verified by compile, package, import, interactive write-path, cancellation, and headless checks |
| Java runtime | 21 | Verified with the Ghidra baseline |
| CPython | 3.10 or later required by project documentation | Bridge tests recorded; exact patch version was not recorded |
| PseudoForge | 0.1.8, commit `414aa57b6585d087b5c8224d20ba916ce767d2c4` | Bundled package directory was reported identical, excluding generated caches |

The smoke program was a native test fixture in `testdata/pseudoforge_smoke.c`.
The report also records processing a saved Ghidra project with `-noanalysis`.

## Not currently claimed

- Runtime compatibility of the reconstructed archive beyond the historical
  12.1.2 observations.
- Ghidra releases other than 12.0, 12.0.3, and the historical 12.1.2 baseline.
- Java runtimes older than 21.
- Alternative Python implementations.
- Every operating system supported by Ghidra. The verification report does not
  state the host operating system for all checks.
- Behavioral identity with IDA/Hex-Rays output.
- Support for every Ghidra processor language, executable format, or compiler.

An unlisted combination may work, but it should be described as untested until
reproduced and documented.

## Compatibility report template

When reporting a working or failing combination, include:

```text
PseudoForge for Ghidra revision:
Ghidra version and distribution filename:
Java vendor and version:
Python implementation and version:
Operating system and architecture:
Program language/compiler specification:
Executable format:
Auto analysis complete: yes/no
Interactive or headless:
Minimal reproduction and observed result:
```

Use only redistributable samples or provide instructions that let maintainers
create an equivalent synthetic sample.

## Versioning policy

Port versions use the upstream engine version plus a Ghidra-port suffix, such as
`0.1.8-ghidra.1`. A change in the upstream portion means the bundled engine was
updated. A change in the suffix identifies a port release around the same
upstream engine. Published tags and archives should include the targeted Ghidra
version in their release notes.

## Host-boundary differences

The port translates Ghidra types and generated identifiers into forms the
upstream matchers understand, then restores actual Ghidra names in returned
artifacts. It uses High P-code rather than Hex-Rays microcode and Ghidra program
transactions rather than IDA database writes. These are semantic adapters, not
a claim that the two decompilers produce identical source text or evidence.
