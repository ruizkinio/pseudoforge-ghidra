# In-tool service contract

`PseudoForgePlugin` registers `pseudoforge.ghidra.PseudoForgeService` with its
Ghidra `PluginTool`. Co-loaded consumers obtain it with
`tool.getService(PseudoForgeService.class)`. This is an in-process Java service,
not another MCP server, socket, or resident Python process.

## API

```java
String analyzeFunction(Program program, Function function, String projectionPolicy,
        boolean export, TaskMonitor monitor) throws Exception;
String analyzeFunction(Program program, Function function, String projectionPolicy,
        boolean export, boolean allowLlm, TaskMonitor monitor) throws Exception;
String getCachedResult(Program program, Address entryPoint);
boolean showCachedResult(Program program, Address entryPoint);
boolean cancel();
```

- Analysis is synchronous and must be called **off the Swing EDT**. It shares the
  UI pipeline and single-operation gate. Busy, uninitialized/disposed, invalid,
  stale, cancelled, or failed requests throw rather than returning success JSON.
- The Program must be open in this tool, and the Function must belong to that
  exact Program object. Null/blank policy means `balanced`; other supported
  values are `review_only` and `aggressive_preview`. Null monitors are allowed
  and use a cancellable internal monitor.
- The five-argument method delegates with `allowLlm=false`. False forces
  `force_deterministic=true`, bypassing provider construction even when tool
  settings enable an LLM. True only permits the already-configured provider;
  it does not enable it or change settings. UI analysis retains its configured
  opt-in behavior; focused analysis remains deterministic.
- Analysis returns per-function worker JSON, **without top-level `forge_text`**.
  Fields including `plan`, `prototype_proposal`, `warnings`, `llm_status`,
  `fingerprint`, `forge_path`, and `artifacts` remain available. The worker's
  protocol and on-disk aggregate format are unchanged.
- Analysis does not open a review window. `export=false` still updates the
  external `.forge` aggregate; true also writes the export bundle. Neither
  overload applies renames, types, comments, or other program-database changes.
- `getCachedResult` returns an empty string for missing/stale/closed/disposed
  results, including null arguments. It never reloads historical `.forge` data.
  `showCachedResult` returns false on a cache miss; true means an EDT display
  request was accepted. A later change or close can still cause it to be dropped.
- `cancel` requests cancellation of the active UI or service operation. True
  means a request was made, not that the operation or process tree has exited.

## Freshness and lifetime

The cache keys are Program **identity** and full Ghidra `Address` values, not
paths, names, or numeric offsets. A capture token records the tool-open lifetime
and `Program.getModificationNumber()` **before** capture. Changes during capture
or worker execution reject the result. Lookups, returned JSON, and EDT display
callbacks check freshness again. Edit/undo/redo invalidate results; close/reopen
invalidates the old lifetime even if another consumer keeps the Program alive.
Closing or disposing releases caches; program-change notifications also clear
stale displayed content on the EDT.

Cache retrieval returns the latest analysis for that function, not a new run or
a policy/LLM-specific cache entry. Inspect `llm_status` and `plan` when reusing it.
The UI's Analyzed functions action explicitly browses **historical, unverified**
`.forge` sections; Show current analysis result requires a fresh in-memory result.

## Verification limits

On 2026-09-18, Java tests passed against Ghidra 12.0 using Temurin 25.0.2
(extension Java 21 bytecode target): 13 cache/schema tests and 3 service API tests.
Nine host-independent worker tests passed, including a non-focused deterministic
request with provider construction mocked to fail if attempted. The extension
build passed. Java tests use Program doubles, not a live database or plugin tool.

No extension was installed and no active Ghidra program was touched. Live service
discovery, actual EDT close/dispose timing, live cancellation/process cleanup,
and rename/type-preview runtime behavior still need a separately authorized
disposable-tool smoke run. Build success is not runtime verification.

Freshness checks are optimistic: they do not hold a Program lock across capture
or a provider call, and cannot revoke JSON already received by a caller. Display
invalidation follows Ghidra event delivery. The worker can write external review
artifacts before a late stale-result rejection or cancellation; these files are
not rolled back. Persisted `.forge` identity/freshness and concurrent aggregate
writes are unchanged by this pass. Full aggregate text still crosses the worker
pipe once, but is not retained in per-function Java sessions.
