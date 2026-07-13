# Changelog

Notable changes to PseudoForge for Ghidra will be documented here. This project
uses a port-specific version suffix to keep its releases distinct from upstream
PseudoForge versions.

## [Unreleased]

### Added

- Reconstructed `src/main/java` source tree and reproducible external-extension
  Gradle build with a pinned wrapper.
- Source/package build verification against Ghidra 12.0 and 12.0.3.
- Public project documentation, contribution and security policies, issue and
  pull request templates, compatibility guidance, citation metadata, and
  original project artwork.

### Changed

- Recovered the installed Ghidra 12.0 `ClangCaseToken.getScalar()` compatibility
  fix from the patched JAR and removed stale prebuilt Java artifacts.
- Moved workstation-specific upstream runbooks under `docs/upstream` while
  retaining their original content and provenance.

## Initial documented snapshot - 2026-07-12

### Added

- Independent Ghidra host integration for the PseudoForge 0.1.8 deterministic
  engine pinned to upstream commit
  `414aa57b6585d087b5c8224d20ba916ce767d2c4`.
- CodeBrowser actions, dockable result previews, `.forge` persistence, exports,
  focused reports, reviewed rename application, type-assisted preview, and
  headless operation against an already analyzed project.
- Verification record for Ghidra 12.1.2, Java 21, and the bundled Python bridge.

This entry describes the state documented by the checked-in extension metadata
and verification report. It does not assign a port version or assert that a
GitHub release or tag has already been published.
