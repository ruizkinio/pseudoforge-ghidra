package pseudoforge.ghidra;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Public service boundary for orchestrators co-loaded in the same Ghidra tool.
 *
 * <p>The string results are JSON so optional consumers do not need a compile-time dependency on
 * PseudoForge's internal session or Gson classes. Analysis remains read-only with respect to the
 * active {@link Program}; it may update external PseudoForge review artifacts.</p>
 */
public interface PseudoForgeService {

    /** Deterministic analysis, regardless of the tool's configured LLM settings. */
    default String analyzeFunction(Program program, Function function, String projectionPolicy,
            boolean export, TaskMonitor monitor) throws Exception {
        return analyzeFunction(program, function, projectionPolicy, export, false, monitor);
    }

    /**
     * Synchronously analyze and cache a function in a Program open in this tool. Must run off the
     * Swing EDT. Returns per-function worker JSON, excluding aggregate {@code forge_text}.
     * {@code allowLlm} permits (but does not enable) the configured LLM provider. Null/blank policy
     * means balanced; supported policies are review_only, balanced, and aggressive_preview.
     * A null monitor is allowed. Throws on cancellation, invalid input, busy/unavailable service,
     * worker failure, or program changes/closure during analysis. Never opens UI or applies a plan.
     */
    String analyzeFunction(Program program, Function function, String projectionPolicy,
            boolean export, boolean allowLlm, TaskMonitor monitor) throws Exception;

    /**
     * Return per-function JSON only for the same open Program and captured modification number;
     * otherwise return an empty string. Does not load historical .forge data. Safe on either thread.
     */
    String getCachedResult(Program program, Address entryPoint);

    /**
     * Request display of a fresh cached result on the EDT. True means accepted, not guaranteed
     * visible: queued work rechecks freshness and may be dropped on change, close, or disposal.
     */
    boolean showCachedResult(Program program, Address entryPoint);

    /** Request best-effort cancellation of the active UI or service operation; not proof of exit. */
    boolean cancel();
}
