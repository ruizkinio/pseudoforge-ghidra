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

## 2026-09-20: Automatic service lifecycle follow-up

Fresh local and remote checks confirmed the clean published baseline
`acde77dfec3a6421f19e751b847a312d2b870099` on `improve/mcp-service-bridge`.
The separate integration owner reported an isolated stock-Ghidra GUI child
exiting 1 with "The same Service implementation cannot be added more than once."
This follow-up does not claim a successful GUI rerun.

The installed Ghidra 12.0 `Project-src.zip` and `Project.jar` bytecode confirm
the lifecycle: `Plugin` queues advertised interfaces implemented by the plugin
in its base constructor. The explicit `registerServiceProvided(..., this)` in
`PseudoForgePlugin` queued the same interface/instance a second time.
`PluginManager` calls `initServices()` after construction and before `init()`;
publishing the duplicate queue entries triggers `ServiceManager.addService()`'s
duplicate-instance assertion. Removing only the explicit registration lets the
framework publish the service once, preserving the annotation and interface.

On removal, `PluginManager` invokes `Plugin.cleanup()`, which calls `dispose()`
before removing the service listener and unregistering services. There was no
explicit deregistration in `PseudoForgePlugin` to remove. Its disposal guards,
resource cleanup, superclass disposal, and service call contracts are unchanged.

Using the JDK/Ghidra paths and forced offline commands above, fresh checks passed:
16 Java tests (13 cache/schema and 3 service API tests), 9 worker tests, and
`test buildExtension`, all with exit code 0. XML testcase counts were checked.
Packaged bytecode retains the service annotation, implemented interface, and
stock superclass constructor call, with no manual service registration/removal
references. The five service methods and Java 21 bytecode target remain intact.
Both ZIPs contain zero Python cache entries; all 259 Python assets and 14 Java
sources match the checkout. The extracted worker ping reports `ok=true`, engine
`0.1.8`, and adapter `ghidra_high_pcode_v1`. Full JAR, extension ZIP, and source
ZIP SHA-256 values are recorded in the external verification manifest.

These are source, bytecode, unit-test, and packaging checks, not a managed-tool
lifecycle test. No fake service registry, reflection-based registration bypass,
or replacement loader was introduced. The separate real-GUI owner must rerun
the stock-loader/managed-PluginTool fixture with the new artifact before GUI
success or publication is claimed. No live user Ghidra, preferences, installed
extensions, sibling repository, commit, or push was touched by this follow-up.

## 2026-09-20: Stable action IDs and display labels

The separate GUI owner reported that the service-registration fix passed its
previous failure point, then the selector action failed key-binding option
validation. The reported second child ran 6.156 seconds and exited 2; zero
remaining owned-job processes is not a GUI success. The failed fixture roots were
not modified or force-cleaned by this follow-up.

Installed Ghidra 12.0 sources confirm that `DockingAction.getFullName()` combines
the internal action name and owner. `ToolActions` uses that full name for
`ToolOptions.registerOption()` and `getActionTrigger()`. The latter reaches
`AbstractOptions.validateOptionName()`, which rejects unquoted consecutive `.`
delimiters. The original internal selector name contained `...`. Inspection
covered all 14 configured actions; only this internal name was invalid.

The selector now has the stable ID `Analyze IOCTL/selector path` and the separate
display label `Analyze IOCTL/selector path...`. A small `addAction` overload keeps
the existing behavior for the other actions. Menu-bar and popup labels,
descriptions, help anchors, `Ctrl+Alt+I`, all other shortcuts, handlers, and
opt-in mutation boundaries are unchanged. The earlier one-line automatic
service-registration fix remains in place; Ghidra's validator was not changed.

`PseudoForgeActionNamesTest` reads the actual registration arguments from the
compiled plugin using the ASM libraries already supplied by Ghidra. It checks
all 14 IDs and configured default bindings through real, in-memory `ToolOptions`
and an XML round-trip, without constructing a PluginTool or invoking handlers.
Before the production fix, this test failed with the exact reported consecutive
delimiters exception (Gradle exit 1). After the fix, all 17 Java tests passed:
the existing 16 plus this focused regression. All 9 worker tests also passed.

Fresh forced offline `test buildExtension`, using the JDK 25/Ghidra 12.0 paths
above, exited 0 with six actionable tasks executed. Fresh XML counts showed no
failures, errors, or skips. Both ZIPs have zero cache entries; all 259 Python
assets and 14 Java sources match. Packaged worker ping and service-interface
checks passed, including absence of redundant service-registration references.
Final JAR, extension ZIP, and source ZIP hashes and frozen handoff copies are
retained with the external verification evidence.

GUI registration of every action and normal tool save/close still require the
separate owner's fresh stock-loader/managed-PluginTool fixture. No GUI was
launched here, and no user preferences, installed extension, live Program,
backend provider, or Ghidra database was exercised. No commit or push was made.

## 2026-09-21: Real GUI service and deterministic worker verification

The two production fixes above subsequently passed the MCP repository's isolated
stock-loader fixture with two real CodeBrowser tools and synthetic Programs.
The first passing baseline recorded 13 checkpoints. The expanded worker run
recorded **16 passing checkpoints**, 27 in-process backend calls (including 10
async status polls and 8 expected errors), and 12 owner-labelled database
inspections. Actual Ghidra decompilation, CPython analysis, populated-cache
retrieval, and opt-in review display all executed through the normal backend.

The tested PseudoForge JAR SHA-256 was
`663700643CB1074ED0475C717BE8D7196C45917C8D6EB9B587B7C7EBEB2997FC`;
the frozen source ZIP was
`9A2A69F2080C33A97D5F6434D6678A9EF3E094A242C5085BFD2CE7BB36F5AF70`.
The worker ran in a fresh owned no-pip virtual environment with user/system site
packages disabled. The actual `allow_llm=false` request returned
`llm_status=forced_deterministic`. No LLM, authentication, or transport operation
was requested. This is application-state isolation, not hard network containment.

The sole `.forge` artifact was 1,185 bytes beneath the owned fixture root;
`export=false` produced no export bundle and `show=false` did not display it.
Explicit subsequent show affected only the owning tool, and cache/show did not
rewrite the artifact. Both synthetic Programs' modification numbers stayed
unchanged. Owned cleanup assertions passed before native JVM exit 0; the runner
also exited 0, with zero remaining job processes and no forced cleanup. Explicit
fixture closure of retained DB/Lucene handles is not plugin-disposal-only proof.

Evidence is retained in the sibling MCP repository under
`build/gui-service-smoke-cece1140-8882-4405-90c8-e3884503b749/output/`, particularly
`verification.json`, `results.json`, `process-exit.json`, and `parent-audit.json`.
Its `docs/GUI_SERVICE_SMOKE.md` records the prior real failures and a separately
corrected fixture JSON-envelope parsing failure rather than relabeling them as
successful runs. The 17 Java and nine worker tests above remain the unit/build
evidence for this unchanged production JAR.

This establishes the exercised shared-loader paths, not restricted-loader
compatibility, real-provider setup, transport, cancellation stress, or throughput.
No installed extension, live user project, credential, or preference was changed.
A documentation-only package refresh may have a new ZIP hash while preserving
the exact verified JAR and source ZIP; its manifest is separate from runtime
evidence. Source publication is separate from installation authorization.
