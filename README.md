# PseudoForge for Ghidra

![PseudoForge for Ghidra](docs/assets/pseudoforge-hero.svg)

Deterministic pseudocode cleanup and review artifacts for programs already
analyzed by Ghidra.

> [!IMPORTANT]
> **Upstream credit:** [PseudoForge](https://github.com/kernullist/PseudoForge)
> was created by **kernullist**. This repository bundles the PseudoForge 0.1.8
> engine pinned to commit
> [`414aa57b6585d087b5c8224d20ba916ce767d2c4`](https://github.com/kernullist/PseudoForge/commit/414aa57b6585d087b5c8224d20ba916ce767d2c4).
> **PseudoForge for Ghidra is an independent port maintained by GitHub user
> [ruizkinio](https://github.com/ruizkinio); it is not an official kernullist
> project and does not imply upstream endorsement.**

PseudoForge for Ghidra connects the pinned deterministic analysis engine to
Ghidra's decompiler, High P-code, symbols, types, call graph, memory map, and
listing. It consumes analysis already present in the Ghidra program database;
it does not replace or rerun Ghidra auto analysis.

## What it provides

- Current-function analysis from the CodeBrowser or Decompiler context menu.
- Searchable simple or side-by-side cleaned pseudocode previews.
- Persistent `.forge` results and exportable review artifacts.
- Focused buffer-contract and selector-path reports when supporting evidence is
  available.
- Opt-in, reviewed local/argument renames with stale-input checks and a Ghidra
  transaction.
- Headless processing of an already analyzed, saved Ghidra project.
- Optional LLM rename candidates, disabled by default and still subject to the
  deterministic validator and explicit review.

The bundled engine, profiles, rules, renderers, and formats come from the pinned
upstream release. The host adapter is Ghidra-specific: Ghidra High P-code and
program transactions replace IDA/Hex-Rays host facilities. Different
decompilers can recover different types, control flow, and C text, so this port
does not claim byte-for-byte UI or pseudocode identity with the IDA plugin.

## Compatibility

The recovered release evidence and current source builds record:

| Component | Verified baseline |
| --- | --- |
| Ghidra | 12.0 and 12.0.3 source builds; 12.1.2 packaged-release evidence |
| Java | Java 21 bytecode target (built locally with Temurin 25) |
| Python | CPython 3.10 or later |
| PseudoForge engine | 0.1.8 at the pinned commit above |

Other versions have not been claimed compatible. Runtime GUI verification of
the reconstructed build remains separate from compilation. See
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for the support policy and
[docs/VERIFICATION.md](docs/VERIFICATION.md) for the dated test evidence.

## Install

1. Obtain an extension archive from a project release you trust, or build one
   from source as described below.
2. In Ghidra, choose **File > Install Extensions...**, press the green plus
   button, and select the archive.
3. Enable **PseudoForgeGhidra**, restart Ghidra, and reopen the CodeBrowser.
4. Choose **File > Configure...**, search for **PseudoForge**, and enable the
   plugin if it was not enabled automatically.
5. Ensure `python3` is on `PATH` on Linux/macOS or the `py` launcher is
   available on Windows. A custom executable can be set in **Edit > Tool
   Options > PseudoForge**.

No separate `pip install` is required for the bundled engine and profiles.
Ghidra itself is not included.

## Quick start

1. Open a program and allow Ghidra auto analysis to finish.
2. Place the cursor in a defined function.
3. Choose **Tools > PseudoForge > Analyze current function** or press
   `Ctrl+Alt+F`.
4. Review the dockable result. Change preview mode through **Tools >
   PseudoForge > Configure preview mode...** if needed.

Running while Ghidra auto analysis is still active is allowed, but any Program
change during capture or worker execution rejects the result. For reliable
results, wait for auto analysis to finish before starting PseudoForge.

## Headless use

`PseudoForgeBatch.java` can consume an existing saved project without rerunning
analysis:

```bash
analyzeHeadless /path/to/project ProjectName \
  -process ProgramName -noanalysis \
  -scriptPath /path/to/PseudoForgeGhidra/ghidra_scripts \
  -postScript PseudoForgeBatch.java \
  --function-regex='DriverDispatch' \
  --output=/path/to/pseudoforge-output
```

Supported options are documented by the script; invoking it with an unknown
option prints an error. Focused selector analysis can add
`--case-value=0x222000 --case-report=selector --helper-depth=2`.

## Safety and data

Normal analysis only reads the Ghidra program and writes PseudoForge artifacts.
Rename application is opt-in, limited to selected function arguments or local
variables, and guarded by a fresh function capture. Type-assisted preview
temporarily applies a signature inside a transaction, re-decompiles, restores
the captured state, and verifies restoration before reporting success.

Interactive results are written to `<program>.forge` beside the executable when
that location is writable, otherwise to Ghidra's user settings directory. API
keys entered for optional rename providers are stored in the Ghidra tool
configuration; use a restricted key and protect that file.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [In-tool service contract and verification limits](docs/SERVICE.md)
- [Compatibility](docs/COMPATIBILITY.md)
- [Verification report](docs/VERIFICATION.md)
- [Screenshot and media guide](docs/SCREENSHOTS.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

## Build from source

Set `GHIDRA_INSTALL_DIR` to an unpacked Ghidra distribution. The build delegates
to that distribution's official `support/buildExtension.gradle`; no Ghidra JARs
are vendored or fetched from unofficial repositories.

```bash
export GHIDRA_INSTALL_DIR=/opt/ghidra_12.0_PUBLIC
./gradlew clean buildExtension
```

On Windows PowerShell:

```powershell
$env:GHIDRA_INSTALL_DIR = 'C:\tools\ghidra_12.0_PUBLIC'
.\gradlew.bat clean buildExtension
```

The installable archive is written to `dist/`. The wrapper pins Gradle 9.2.1,
the version shipped by Ghidra 12.0. The host-independent worker tests run with:

```bash
python3 -m unittest -v tests.test_ghidra_worker
```

Cache/lifecycle and service API unit tests run with `./gradlew test` (or
`.\gradlew.bat test` on Windows) against the selected Ghidra installation without
opening a program or installing the extension.

## License

This independent port is available under the [MIT License](LICENSE). Bundled
upstream PseudoForge components retain their MIT notice; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
`data/python/PSEUDOFORGE_UPSTREAM_LICENSE`. Ghidra is not redistributed.

When citing the port, use [CITATION.cff](CITATION.cff) and preserve separate
credit to kernullist for upstream PseudoForge.
