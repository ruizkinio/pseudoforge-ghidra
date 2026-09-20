# Architecture

## Design goal

The port keeps PseudoForge's deterministic analysis semantics intact and
replaces only the IDA/Hex-Rays host boundary. The native Java layer owns every
Ghidra API call. A short-lived JSON worker loads the bundled Python engine for
one request, so engine exceptions and provider output cannot corrupt Ghidra's
JVM state.

```mermaid
flowchart TD
    A[Existing Ghidra program database] --> B[Native Java capture]
    B --> C[Decompiler and High P-code evidence]
    B --> D[Symbols, types, calls, listing, memory map]
    C --> E[JSON bridge]
    D --> E
    E --> F[Bundled PseudoForge 0.1.8 engine]
    F --> G[Dockable review and export artifacts]
    F --> H[Validated rename proposals]
    H --> I[Explicit Ghidra transaction]
```

## Native components

| Class | Responsibility |
| --- | --- |
| `PseudoForgePlugin` | Plugin lifecycle, menus, context actions, background tasks, cancellation, and session cache |
| `PseudoForgeService` | In-tool synchronous JSON API, deterministic by default; explicit LLM permission and EDT-only display requests |
| `AnalysisSession` / `AnalysisSessionCache` | Per-function result without aggregate text; Program identity, address-space-aware keys, captured modification state, and tool-open lifetime checks |
| `GhidraCaptureService` | Decompiler, High P-code, local/type/call evidence, helper captures, and focused listing slices |
| `EngineBridge` | Locates the installed worker, launches configured CPython, enforces the single-response protocol, and terminates the process tree without blocking on inherited pipes |
| `PseudoForgeResultsProvider` | Searchable dockable simple/side-by-side review, copy, save, warnings, and focused reports |
| `AnalyzedFunctionsDialog` | Filterable, sortable chooser for persisted `.forge` function sections |
| `RenameApplier` | Identity/staleness preflight, validator-approved selection, and transactional local/argument writes |
| `TypeAssistedPreviewService` | C signature parsing, full signature snapshot, temporary application/re-decompile, explicit restoration, and exact state check |
| `PseudoForgeSettings` / `SettingsDialog` | Persistent Ghidra tool options and configuration UI |
| `PseudoForgeBatch` | Headless traversal of an existing saved program with optional focused selector mode |

## Engine boundary

`pseudoforge_ghidra_worker.py` accepts one JSON object on standard input and
emits one JSON object on standard output. It redirects incidental engine output
to standard error to preserve framing. Commands are:

- `ping`: verify Python, bundled PseudoForge version, and adapter version.
- `analyze`: construct upstream capture/schema objects, run the plan builder,
  render output, persist `.forge`, optionally export a bundle, and return the
  complete plan and prototype proposal.
- `list_forge`: parse persisted per-function sections for the native chooser.
- `provider_catalog`: return the ordered upstream provider definitions.
- `discover_models`: use the selected upstream provider's discovery behavior.
- `settings_status`: validate and report the effective profile, rule, provider,
  and target context shown by the native settings UI.

The worker is short-lived by design. Cancellation terminates the active child
process. There is no listening socket or resident service.

## Evidence translation

Ghidra's `HighFunction` and `PcodeOpAST` graph is translated to the upstream
`IrEvidence` schema. Function locals are taken from the decompiler's
`LocalSymbolMap`; calls and constants are derived from High P-code; listing
instructions and references supply focused selector CFG slices. Helper
functions are resolved through Ghidra's `FunctionManager` and captured to the
configured depth.

The text adapter normalizes primitive spellings with equivalent widths. A
collision-free, reversible name adapter maps Ghidra-generated identifiers to
the conventional defaults recognized by upstream matchers and restores the
actual Ghidra identifiers in every returned plan, artifact, preview, and
`.forge` section. User-defined or otherwise locked names are preserved. All
higher-level facts remain attributable to the decompiler, program database,
profile, rule, or listing evidence.

## State and write boundaries

Analysis sessions are cached by open `Program` identity and full `Address`,
with explicit close/dispose cleanup. Capture begins with a modification/lifetime
token; a changed or closed Program cannot publish a successful result. Cached
lookups and queued EDT displays recheck the token. Durable results use the
upstream `.forge` representation; its whole-program text is not retained in each
session. Normal analysis never changes the Program. See [SERVICE.md](SERVICE.md)
for the API, consent boundary, and verification limits.

Selected renames run in one committed transaction after re-capture preflight.
Type-assisted preview snapshots all signature-relevant Ghidra state, applies
the temporary signature, re-decompiles, and explicitly restores the snapshot in
the same transaction. The transaction commits only the net-restored state; a
restoration failure aborts it. The service then re-resolves the database
function and compares calling convention, storage, types, names, sources,
comments, flags, stack purge, and prototype with the snapshot before reporting
success.
