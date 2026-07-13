# Upstream verification report

This historical report accompanied the recovered 12.1.2 package. Its claims
are retained as provenance and are not a substitute for rebuilding the current
source tree.

Tested on 2026-07-12 against the official Ghidra 12.1.2 public distribution and
Java 21.

## Completed checks

| Check | Result |
| --- | --- |
| Compile all 12 extension Java classes against Ghidra 12.1.2 APIs | Pass |
| Build with Ghidra's official `buildExtension.gradle` | Pass |
| Seven worker tests: protocol, primitive/identifier adaptation and restoration, provider catalog/model discovery, settings status, NTSTATUS rendering, `.forge`, export, and structured error paths | Pass: 7 of 7 |
| Bundled `ida_pseudoforge` package versus pinned upstream commit | Pass: directory diff is empty (excluding generated Python caches) |
| Full upstream test-module sweep from the expected upstream working directory | 98 modules pass; 30 fail exactly as in the pristine upstream Linux/source-identity baseline (Windows path, build-identity, or Qt assumptions) |
| Import native smoke binary, run Ghidra auto analysis, then execute PseudoForge batch | Pass: 1 function succeeded, 0 failed, 19 artifacts |
| Reopen the saved project with `-process ... -noanalysis` and run PseudoForge | Pass: 1 function succeeded, 0 failed |
| Focused `--case-value=0x222000 --case-report=selector` on the already analyzed project | Pass; focused report created |
| Saved-project capture and write-path probe | Pass: 6 variables and 2 calls captured; function/local rename apply and undo restored their original states |
| Cancellation and worker-tree termination | Pass in headless Ghidra: live slow worker cancelled, invocation exited with `CancelledException`, bridge idle afterward |
| Rename write scope | Pass in headless Ghidra: only decompiler locals/arguments, explicit selection, identity preflight, one transaction, undo restoration |
| Type-assisted preview write scope | Pass in headless Ghidra: success and forced-failure paths restored the full signature snapshot; custom parameter storage also restored exactly |

## End-to-end smoke observation

The native sample function was decompiled from the Ghidra analysis database.
PseudoForge produced the upstream export bundle and translated the following
constants in cleaned output:

- `0xC00000E8` to `STATUS_INVALID_USER_BUFFER`
- `0xC0000010` to `STATUS_INVALID_DEVICE_REQUEST`
- `0xC0000023` to `STATUS_BUFFER_TOO_SMALL`
- `0xC000000D` to `STATUS_INVALID_PARAMETER`

This confirms the end-to-end path from an analyzed Ghidra program through the
native capture adapter, bundled PseudoForge engine, renderer, `.forge` store,
and export writer.

The saved-project verification also exercised the actual Ghidra transaction
APIs, decompiler-local rename command, type-assisted temporary signature, exact
snapshot restoration, custom variable storage, forced engine failure, and live
worker cancellation. These are runtime observations, not source-only claims.

## Reproduction

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1.2_PUBLIC
./gradlew clean buildExtension
python3 -m unittest -v tests.test_ghidra_worker
gcc -O1 -g -o /tmp/pseudoforge_smoke testdata/pseudoforge_smoke.c
```

After installing the extension, import `/tmp/pseudoforge_smoke`, allow Ghidra
auto analysis to finish, save the project, and use the `-noanalysis` command in
the main README to verify the saved-analysis path.

## Interpretation of parity

The port uses the same engine and exposes every upstream plugin action. Ghidra
and Hex-Rays generate different C text and intermediate representations, so
byte-for-byte decompiler/UI identity is neither technically meaningful nor
claimed. The parity target is the complete user workflow, deterministic engine,
analysis schemas, artifacts, validation gates, and safety behavior, with native
Ghidra evidence substituted at the host boundary. Passing this matrix is strong
evidence for that target; it is not a mathematically honest guarantee that no
future binary, provider, platform, or Ghidra configuration can expose a defect.
