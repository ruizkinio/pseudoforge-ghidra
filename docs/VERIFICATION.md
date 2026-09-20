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

## 2026-09-20: Source packaging verification

Fresh source verification used Ghidra 12.0, Gradle 9.2.1, Temurin 25.0.2+10,
and CPython 3.11.0. This is separate from the historical runtime checks above.

Inspection of the installed `support/buildExtension.gradle` confirmed that
`buildExtension` copies the project through a child `from(project.projectDir)`
specification; `zipSource` separately packages `src/main/java/`.
[Gradle's CopySpec documentation](https://docs.gradle.org/current/userguide/working_with_files.html#sec:filtering_files)
confirms that task-level exclusions apply to child specifications. Both archive
tasks now exclude `**/__pycache__/**`, `**/*.pyc`, and `**/*.pyo` without excluding
Python source or removing caches from the working tree.

```powershell
$env:JAVA_HOME = 'C:\Program Files\Eclipse Adoptium\jdk-25.0.2.10-hotspot'
$env:GHIDRA_INSTALL_DIR = 'C:\Program Files\Ghidra'
$env:PYTHONDONTWRITEBYTECODE = '1'
python -B -m unittest -v tests.test_ghidra_worker
.\gradlew.bat test buildExtension --offline --no-daemon --console=plain `
  --rerun-tasks --no-build-cache --info `
  "-Dorg.gradle.java.home=$env:JAVA_HOME" `
  -Dorg.gradle.java.installations.auto-download=false
```

| Check | Observed result |
| --- | --- |
| Python worker suite | 9 passed |
| Fresh Java test XML, checked against testcase elements | 13 cache/schema tests + 3 service tests; 0 failures, errors, or skips |
| Forced offline `test buildExtension` | Pass; 6 actionable tasks executed with the specified JDK |
| Extension and nested source ZIP entry names | Zero `__pycache__` directories, `.pyc`, or `.pyo` entries |
| `data/python` paths and SHA-256 hashes versus non-cache source | All 259 assets preserved: 191 `.py` files and 68 supporting files |
| All packaged `.py` paths and hashes versus checkout | 192 match, including the worker test file outside `data/python` |
| Nested source ZIP versus checkout | All 14 Java sources match, including `PseudoForgeService.java` |
| Packaged service interface | Both analysis overloads, cache/display methods, and cancellation intact; Java 21 bytecode (major 65) |
| Extracted packaged worker ping | `ok=true`, version `0.1.8`, adapter `ghidra_high_pcode_v1` |

The earlier count of 259 Python assets did not include the 97 additional cache
files. The source packaging change omits those caches; it does not modify the
bundled engine. The generated artifact is
`dist/ghidra_12.0_PUBLIC_20260920_PseudoForgeGhidra.zip`. Its final SHA-256 and
entry/test manifests are recorded with the verification logs outside the
checkout, since this document itself is included in the ZIP.

No generated caches or archives were manually edited or deleted. No live Ghidra
program, installation, commit, or push was involved. Unit tests and packaging
checks do not establish live service discovery, UI, or mutation-path behavior.
