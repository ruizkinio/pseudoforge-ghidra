package pseudoforge.ghidra;

import java.awt.Component;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.swing.SwingUtilities;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import docking.ActionContext;
import docking.action.DockingAction;
import docking.action.KeyBindingData;
import docking.action.MenuData;
import docking.widgets.OptionDialog;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.decompile.DecompilerActionContext;
import ghidra.app.services.ProgramManager;
import ghidra.app.decompiler.ClangCaseToken;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.framework.Application;
import ghidra.framework.model.DomainObjectListener;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.HelpLocation;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.Task;
import ghidra.util.task.TaskLauncher;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

/**
 * Native Ghidra integration for PseudoForge's deterministic cleanup engine.
 */
//@formatter:off
@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = "PseudoForge",
    category = PluginCategoryNames.ANALYSIS,
    shortDescription = "Deterministic pseudocode cleanup and kernel-aware review artifacts",
    description = "Analyzes existing Ghidra decompiler output, creates side-by-side review/export " +
        "artifacts, performs focused selector/buffer analysis, and applies only explicitly " +
        "selected validator-approved local or argument renames.",
    servicesProvided = { PseudoForgeService.class },
    servicesRequired = { ProgramManager.class }
)
//@formatter:on
public final class PseudoForgePlugin extends ProgramPlugin implements PseudoForgeService {
    private static final String OWNER = "PseudoForge";
    private static final Pattern CASE_LABEL = Pattern.compile(
        "^\\s*case\\s+([^:]+?)\\s*:", Pattern.CASE_INSENSITIVE);

    private final AnalysisSessionCache sessions = new AnalysisSessionCache();
    private final AtomicBoolean taskRunning = new AtomicBoolean();
    private final AtomicReference<TaskMonitor> activeMonitor = new AtomicReference<>();
    private final DomainObjectListener programListener = event -> onEdt(this::clearStaleDisplay);

    private PseudoForgeSettings settings;
    private EngineBridge bridge;
    private PseudoForgeResultsProvider resultsProvider;
    private AnalysisSessionCache.CaptureState displayedState;
    private volatile boolean ready;
    private volatile boolean disposed;

    public PseudoForgePlugin(PluginTool tool) {
        super(tool);
    }

    @Override
    protected void init() {
        super.init();
        settings = new PseudoForgeSettings(tool);
        bridge = new EngineBridge(settings);
        resultsProvider = new PseudoForgeResultsProvider(tool, getName());
        registerActions();
        for (Program program : tool.getService(ProgramManager.class).getAllOpenPrograms()) {
            programOpened(program);
        }
        ready = true;
    }

    @Override
    protected void programOpened(Program program) {
        if (sessions.opened(program)) {
            program.addListener(programListener);
        }
        super.programOpened(program);
    }

    @Override
    protected void programClosed(Program program) {
        sessions.closed(program);
        program.removeListener(programListener);
        onEdt(this::clearStaleDisplay);
        super.programClosed(program);
    }

    @Override
    public void dispose() {
        disposed = true;
        ready = false;
        for (Program program : sessions.openPrograms()) {
            program.removeListener(programListener);
        }
        sessions.dispose();
        cancel();
        Runnable cleanup = () -> {
            displayedState = null;
            if (resultsProvider != null) {
                resultsProvider.clearResult();
                resultsProvider.removeFromTool();
            }
        };
        if (SwingUtilities.isEventDispatchThread()) {
            cleanup.run();
        }
        else {
            SwingUtilities.invokeLater(cleanup);
        }
        super.dispose();
    }

    private void registerActions() {
        addAction("Analyze current function", List.of("Analyze current function"), true,
            "ctrl alt F", true, context -> analyzeCurrent(context, true));
        addAction("Show current analysis result", List.of("Show current analysis result"), true,
            "ctrl alt P", true, this::showCurrentResult);
        addAction("Analyzed functions", List.of("Analyzed functions..."), false,
            "ctrl alt shift P", false, context -> showAnalyzedFunctions());
        addAction("Export cleaned pseudocode", List.of("Export cleaned pseudocode"), true,
            "ctrl alt shift F", true, this::exportCurrent);
        addAction("Analyze buffer contract for cursor case",
            List.of("Analyze buffer contract for cursor case"), true, "ctrl alt B", true,
            context -> analyzeCursorCase(context, "buffer"));
        addAction("Analyze buffer contract by case value",
            List.of("Analyze buffer contract by case value..."), true, null, true,
            context -> analyzePromptedCase(context, "buffer"));
        addAction("Analyze IOCTL/selector path", "Analyze IOCTL/selector path...",
            List.of("Selector Analysis", "Analyze IOCTL/selector path..."), true,
            "ctrl alt I", true, context -> analyzeSelectorPath(context));
        addAction("Cancel current operation", List.of("Cancel current operation"), false,
            null, false, context -> cancelCurrentTask());
        addAction("Apply selected renames",
            List.of("Advanced", "Apply selected renames to Ghidra program..."), false,
            null, true, this::requestApplyRenames);
        addAction("Type-assisted re-decompile preview",
            List.of("Advanced", "Type-assisted re-decompile preview"), false,
            null, true, this::requestTypeAssistedPreview);
        addAction("Configure LLM rename assist", List.of("Configure LLM rename assist..."),
            false, null, false, context -> showSettings(true));
        addAction("Configure profile directory", List.of("Configure profile directory..."),
            false, null, false, context -> configureProfileDirectory());
        addAction("Configure preview mode", List.of("Configure preview mode..."),
            false, "ctrl alt shift V", false, context -> configurePreviewMode());
        addAction("Show settings", List.of("Show settings"), false, null, false,
            context -> showSettingsSummary());
    }

    private void addAction(String actionName, List<String> relativeMenuPath, boolean popup,
            String keyBinding, boolean requiresFunction, Consumer<ActionContext> handler) {
        addAction(actionName, actionName, relativeMenuPath, popup, keyBinding, requiresFunction,
            handler);
    }

    private void addAction(String actionId, String displayName, List<String> relativeMenuPath,
            boolean popup, String keyBinding, boolean requiresFunction,
            Consumer<ActionContext> handler) {
        DockingAction action = new DockingAction(actionId, getName()) {
            @Override
            public void actionPerformed(ActionContext context) {
                handler.accept(context);
            }

            @Override
            public boolean isEnabledForContext(ActionContext context) {
                if ("Cancel current operation".equals(actionId)) {
                    return taskRunning.get();
                }
                if (!requiresFunction) {
                    return true;
                }
                return currentProgram != null && functionForContext(context) != null;
            }
        };
        List<String> menu = new ArrayList<>();
        menu.add("Tools");
        menu.add("PseudoForge");
        menu.addAll(relativeMenuPath);
        action.setMenuBarData(new MenuData(menu.toArray(String[]::new), null, "PseudoForge"));
        if (popup) {
            action.setPopupMenuData(new MenuData(new String[] { "PseudoForge", displayName },
                null, "PseudoForge"));
        }
        if (keyBinding != null && !keyBinding.isBlank()) {
            action.setKeyBindingData(new KeyBindingData(keyBinding));
        }
        action.setDescription(displayName);
        action.setHelpLocation(new HelpLocation("PseudoForge", helpAnchor(displayName)));
        tool.addAction(action);
    }

    private static String helpAnchor(String actionName) {
        return actionName.replaceAll("[^A-Za-z0-9]+", "_")
                .replaceAll("^_+|_+$", "");
    }

    private void analyzeCurrent(ActionContext context, boolean promptPolicy) {
        String policy = promptPolicy ? chooseProjectionPolicy() : "review_only";
        if (policy == null) {
            return;
        }
        settings.setProjectionPolicy(policy);
        AnalysisSpec spec = AnalysisSpec.normal(policy);
        runAnalysis(context, spec, true, null);
    }

    private void exportCurrent(ActionContext context) {
        AnalysisSpec spec = AnalysisSpec.export("review_only");
        runAnalysis(context, spec, false, session -> {
            JsonObject artifacts = session.result().getAsJsonObject("artifacts");
            Msg.showInfo(this, tool.getToolFrame(), "PseudoForge export complete",
                "Exported " + (artifacts == null ? 0 : artifacts.size()) +
                    " artifacts:\n" + (artifacts == null ? "" : formatArtifacts(artifacts)));
        });
    }

    private void analyzeCursorCase(ActionContext context, String reportKind) {
        Integer helperDepth = askHelperDepth();
        if (helperDepth == null) {
            return;
        }
        CursorCase cursor = cursorCase(context);
        AnalysisSpec spec = AnalysisSpec.focused("review_only", cursor.value(),
            cursor.entry(), cursor.line(), helperDepth, reportKind);
        runAnalysis(context, spec, true, null);
    }

    private void analyzePromptedCase(ActionContext context, String reportKind) {
        Long value = askCaseValue();
        if (value == null) {
            return;
        }
        Integer helperDepth = askHelperDepth();
        if (helperDepth == null) {
            return;
        }
        AnalysisSpec spec = AnalysisSpec.focused("review_only", value,
            cursorAddress(context), 0, helperDepth, reportKind);
        runAnalysis(context, spec, true, null);
    }

    private void analyzeSelectorPath(ActionContext context) {
        CursorCase cursor = cursorCase(context);
        Long value = cursor.value();
        if (value == null) {
            value = askCaseValue();
        }
        if (value == null) {
            return;
        }
        Integer helperDepth = askHelperDepth();
        if (helperDepth == null) {
            return;
        }
        AnalysisSpec spec = AnalysisSpec.focused("review_only", value,
            cursor.entry(), cursor.line(), helperDepth, "selector");
        runAnalysis(context, spec, true, null);
    }

    private void runAnalysis(ActionContext context, AnalysisSpec spec, boolean showPreview,
            Consumer<AnalysisSession> completion) {
        Program program = currentProgram;
        Function function = functionForContext(context);
        if (program == null || function == null) {
            Msg.showWarn(this, tool.getToolFrame(), "PseudoForge",
                "Place the cursor inside a defined function first.");
            return;
        }
        if (AutoAnalysisManager.getAnalysisManager(program).isAnalyzing()) {
            int choice = OptionDialog.showYesNoDialog(tool.getToolFrame(),
                "Ghidra analysis is still running",
                "PseudoForge is designed to consume completed auto-analysis results. Continue with " +
                    "the current partial state?");
            if (choice != OptionDialog.YES_OPTION) {
                return;
            }
        }

        launchTask(spec.export() ? "PseudoForge export" : "PseudoForge analysis", monitor -> {
            AnalysisOutcome outcome = performAnalysis(program, function, spec, true, monitor);
            AnalysisSession session = outcome.session();
            Long finalCommandValue = outcome.commandValue();
            return () -> {
                if (!sessions.isCurrent(session)) {
                    return;
                }
                if (showPreview) {
                    showSession(session, spec.focused(), finalCommandValue, spec.reportKind());
                }
                if (completion != null) {
                    completion.accept(session);
                }
            };
        });
    }

    private AnalysisOutcome performAnalysis(Program program, Function function, AnalysisSpec spec,
            boolean allowLlm, TaskMonitor monitor) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) {
            throw new IllegalStateException("Synchronous PseudoForge analysis must run off the EDT");
        }
        if (!ready || disposed) {
            throw new IllegalStateException("PseudoForge is not available");
        }
        if (program == null || function == null || function.getProgram() != program) {
            throw new IllegalArgumentException("Program and function must identify the same open program");
        }
        AnalysisSessionCache.CaptureState state = sessions.snapshot(program);
        Address entry = function.getEntryPoint();
        String name = function.getName();
        monitor.checkCancelled();
        GhidraCaptureService captureService =
            new GhidraCaptureService(settings.decompilerTimeoutSeconds());
        Long commandValue = spec.commandValue();
        GhidraCaptureService.CaptureBundle bundle = captureService.capture(program, function,
            spec.focusedEntry(), commandValue, spec.helperDepth(), spec.focused(), monitor);
        if (spec.focused() && commandValue == null) {
            commandValue = resolveCaseFromText(bundle.rawText(), spec.cursorLine());
            if (commandValue == null) {
                throw new IllegalStateException(
                    "Could not resolve a concrete switch case under the cursor. Use the by-value action.");
            }
            JsonObject slice = GhidraCaptureService.captureDisassemblySlice(program, function,
                spec.focusedEntry(), commandValue.longValue(), monitor);
            if (slice != null) {
                bundle.disasmSlices().add(slice);
            }
        }

        monitor.checkCancelled();
        sessions.requireCurrent(state);
        ArtifactPaths paths = artifactPaths(program);
        JsonObject request = new JsonObject();
        request.addProperty("command", "analyze");
        request.add("capture", bundle.capture());
        request.add("helper_captures", bundle.helperCaptures());
        request.add("helper_capture_ledger", bundle.helperCaptureLedger());
        request.add("disasm_slices", bundle.disasmSlices());
        JsonObject options = settings.engineOptions().deepCopy();
        options.addProperty("projection_policy", spec.projectionPolicy());
        options.addProperty("helper_depth", spec.helperDepth());
        options.addProperty("target_path", paths.targetPath().toString());
        options.addProperty("forge_path", paths.forgePath().toString());
        if (spec.export()) {
            options.addProperty("output_dir", paths.outputDirectory().toString());
        }
        if (commandValue != null) {
            JsonArray values = new JsonArray();
            values.add(Long.toUnsignedString(commandValue.longValue()));
            options.add("case_values", values);
            options.addProperty("case_report", spec.reportKind());
        }
        if (spec.focused() || !allowLlm) {
            options.addProperty("force_deterministic", true);
        }
        request.add("options", options);
        monitor.setMessage(spec.focused() ? "Running deterministic focused PseudoForge analysis"
                : "Running PseudoForge analysis");
        monitor.checkCancelled();
        sessions.requireCurrent(state);
        JsonObject response = bridge.invoke(request, monitor);
        monitor.checkCancelled();
        sessions.requireCurrent(state);
        AnalysisSession session = sessionFromResponse(program, entry, name, response);
        monitor.checkCancelled();
        sessions.put(state, session);
        return new AnalysisOutcome(session, commandValue);
    }

    @Override
    public String analyzeFunction(Program program, Function function, String projectionPolicy,
            boolean export, boolean allowLlm, TaskMonitor monitor) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) {
            throw new IllegalStateException("Synchronous PseudoForge analysis must run off the EDT");
        }
        if (program == null || function == null || function.getProgram() != program) {
            throw new IllegalArgumentException("Program and function must identify the same open program");
        }
        if (!ready || disposed) {
            throw new IllegalStateException("PseudoForge is not available");
        }
        String policy = projectionPolicy == null || projectionPolicy.isBlank()
                ? "balanced" : projectionPolicy;
        if (!List.of("review_only", "balanced", "aggressive_preview").contains(policy)) {
            throw new IllegalArgumentException("Unsupported projection policy: " + policy);
        }
        if (!taskRunning.compareAndSet(false, true)) {
            throw new IllegalStateException("Another PseudoForge operation is already running");
        }

        TaskMonitor effectiveMonitor = monitor == null || monitor == TaskMonitor.DUMMY
                ? new TaskMonitorAdapter(true) : monitor;
        activeMonitor.set(effectiveMonitor);
        AnalysisSession session = null;
        try {
            onEdt(() -> tool.contextChanged(null));
            AnalysisSpec spec = export ? AnalysisSpec.export(policy) : AnalysisSpec.normal(policy);
            session = performAnalysis(program, function, spec, allowLlm, effectiveMonitor).session();
            String json = session.result().toString();
            effectiveMonitor.checkCancelled();
            if (disposed || !sessions.isCurrent(session)) {
                throw new IllegalStateException("Program changed or closed during PseudoForge analysis");
            }
            return json;
        }
        catch (Exception error) {
            if (session != null) {
                sessions.remove(session);
            }
            throw error;
        }
        finally {
            activeMonitor.compareAndSet(effectiveMonitor, null);
            taskRunning.set(false);
            onEdt(() -> tool.contextChanged(null));
        }
    }

    @Override
    public String getCachedResult(Program program, Address entryPoint) {
        AnalysisSession session = program == null || entryPoint == null
                ? null : sessionFor(program, entryPoint);
        if (session == null) {
            return "";
        }
        String json = session.result().toString();
        return !disposed && sessions.isCurrent(session) ? json : "";
    }

    @Override
    public boolean showCachedResult(Program program, Address entryPoint) {
        AnalysisSession session = program == null || entryPoint == null
                ? null : sessionFor(program, entryPoint);
        if (session == null) {
            return false;
        }
        onEdt(() -> showSession(session, false, null, ""));
        return true;
    }

    @Override
    public boolean cancel() {
        TaskMonitor monitor = activeMonitor.get();
        boolean cancelled = false;
        if (monitor != null) {
            monitor.cancel();
            cancelled = true;
        }
        if (bridge != null) {
            cancelled |= bridge.cancel();
        }
        return cancelled;
    }

    private AnalysisSession sessionFromResponse(Program program, Address entry, String name,
            JsonObject response) {
        String raw = response.has("raw_text") ? response.get("raw_text").getAsString() : "";
        String cleaned = response.has("cleaned_text") ? response.get("cleaned_text").getAsString() : "";
        String fingerprint = response.has("fingerprint") ? response.get("fingerprint").getAsString() : "";
        String forgePath = response.has("forge_path") ? response.get("forge_path").getAsString() : "";
        JsonObject plan = response.getAsJsonObject("plan");
        int renames = size(plan, "renames");
        int flows = size(plan, "flow_rewrites");
        int warnings = response.has("warnings") ? response.getAsJsonArray("warnings").size() : 0;
        String llm = response.has("llm_status") ? response.get("llm_status").getAsString() : "disabled";
        String summary = name + " @ " + entry + "  |  " +
            renames + " rename candidate(s)  |  " + flows + " flow rewrite(s)  |  " +
            warnings + " warning(s)  |  LLM: " + llm;
        return new AnalysisSession(program, entry, name, fingerprint,
            raw, cleaned, summary, forgePath, response);
    }

    private void showSession(AnalysisSession session, boolean focused, Long commandValue,
            String reportKind) {
        AnalysisSessionCache.CaptureState state = sessions.stateFor(session);
        if (disposed || state == null) {
            return;
        }
        String content = session.cleanedText();
        String title = "PseudoForge: " + session.functionName() + " " + session.entryPoint();
        String filename = safeName(session.functionName()) + ".cleaned.cpp";
        if (focused && session.result().has("case_report")) {
            content = session.result().get("case_report").getAsString();
            String value = commandValue == null ? "case" : "0x" +
                Long.toUnsignedString(commandValue.longValue(), 16).toUpperCase();
            title = "PseudoForge " + reportKind + " analysis: " + session.functionName() + " " + value;
            filename = safeName(session.functionName()) + "-" + value + "-" + reportKind + ".md";
        }
        if (!sessions.isCurrent(session)) {
            return;
        }
        displayedState = state;
        resultsProvider.showResult(title, session.rawText(), content, session.summary(), filename,
            "side_by_side".equals(settings.previewMode()));
        tool.setStatusInfo("PseudoForge analysis complete for " + session.functionName());
    }

    private void showCurrentResult(ActionContext context) {
        Function function = functionForContext(context);
        if (currentProgram == null || function == null) {
            return;
        }
        AnalysisSession session = sessionFor(currentProgram, function.getEntryPoint());
        if (session != null) {
            showSession(session, false, null, "");
            return;
        }
        Msg.showInfo(this, tool.getToolFrame(), "PseudoForge",
            "No fresh result for this function. Run Analyze current function again.\n" +
                "Historical .forge sections are available through Analyzed functions.");
    }

    private void showAnalyzedFunctions() {
        if (currentProgram == null) {
            Msg.showInfo(this, tool.getToolFrame(), "PseudoForge", "Open a program first.");
            return;
        }
        loadForgeSections();
    }

    private void loadForgeSections() {
        ArtifactPaths paths;
        AnalysisSessionCache.CaptureState state;
        try {
            state = sessions.snapshot(currentProgram);
            paths = artifactPaths(currentProgram);
        }
        catch (Exception error) {
            showError("Could not resolve PseudoForge artifact path", error);
            return;
        }
        if (!Files.isRegularFile(paths.forgePath())) {
            Msg.showInfo(this, tool.getToolFrame(), "PseudoForge",
                "No aggregate .forge file exists yet. Run Analyze current function first.\n" +
                    paths.forgePath());
            return;
        }
        launchTask("Load PseudoForge analyzed functions", monitor -> {
            JsonObject request = new JsonObject();
            request.addProperty("command", "list_forge");
            request.addProperty("path", paths.forgePath().toString());
            JsonObject response = bridge.invoke(request, monitor);
            JsonArray sections = response.getAsJsonArray("sections");
            return () -> {
                if (sessions.isCurrent(state)) {
                    showForgeSections(state, paths.forgePath(), sections);
                }
            };
        });
    }

    private void showForgeSections(AnalysisSessionCache.CaptureState state, Path forgePath,
            JsonArray sections) {
        if (sections == null || sections.isEmpty()) {
            Msg.showInfo(this, tool.getToolFrame(), "PseudoForge", "The .forge file has no sections.");
            return;
        }
        AnalyzedFunctionsDialog dialog = new AnalyzedFunctionsDialog(sections);
        tool.showDialog(dialog);
        if (!sessions.isCurrent(state)) {
            return;
        }
        JsonObject selected = dialog.selectedSection();
        if (selected == null) {
            return;
        }
        String name = selected.get("name").getAsString();
        String raw = selected.has("raw_pseudocode") ? selected.get("raw_pseudocode").getAsString() : "";
        String text = selected.get("text").getAsString();
        displayedState = state;
        resultsProvider.showResult("PseudoForge historical: " + name, raw, text,
            "Historical section (freshness not verified) from " + forgePath,
            forgePath.getFileName().toString(),
            "side_by_side".equals(settings.previewMode()));
    }

    private void requestApplyRenames(ActionContext context) {
        Function function = functionForContext(context);
        if (currentProgram == null || function == null) {
            return;
        }
        AnalysisSession session = sessionFor(currentProgram, function.getEntryPoint());
        if (session == null) {
            runAnalysis(context, AnalysisSpec.normal("review_only"), false,
                this::chooseAndApplyRenames);
            return;
        }
        chooseAndApplyRenames(session);
    }

    private void chooseAndApplyRenames(AnalysisSession session) {
        if (!sessions.isCurrent(session)) {
            return;
        }
        JsonObject plan = session.result().getAsJsonObject("plan");
        JsonArray renames = plan == null ? null : plan.getAsJsonArray("renames");
        RenameSelectionDialog dialog = new RenameSelectionDialog(renames);
        tool.showDialog(dialog);
        List<JsonObject> selected = dialog.selectedRenames();
        if (selected.isEmpty() || !sessions.isCurrent(session)) {
            return;
        }
        Function function = session.program().getFunctionManager().getFunctionAt(session.entryPoint());
        if (function == null) {
            Msg.showWarn(this, tool.getToolFrame(), "PseudoForge rename apply",
                "The analyzed function no longer exists. Re-run analysis on the current program.");
            return;
        }
        launchTask("Apply PseudoForge renames", monitor -> {
            if (!sessions.isCurrent(session)) {
                throw new IllegalStateException("PseudoForge result is stale; run analysis again");
            }
            RenameApplier.ApplyResult result = RenameApplier.apply(session.program(), function, session,
                selected, new GhidraCaptureService(settings.decompilerTimeoutSeconds()), monitor);
            if (!result.applied().isEmpty()) {
                sessions.remove(session);
            }
            return () -> Msg.showInfo(this, tool.getToolFrame(),
                "PseudoForge rename apply",
                "Applied: " + result.applied().size() + "\n" +
                    String.join("\n", result.applied()) +
                    (result.rejected().isEmpty() ? "" : "\n\nRejected: " +
                        result.rejected().size() + "\n" + String.join("\n", result.rejected())) +
                    "\n\nRe-run analysis before applying more renames.");
        });
    }

    private void requestTypeAssistedPreview(ActionContext context) {
        Function function = functionForContext(context);
        if (currentProgram == null || function == null) {
            return;
        }
        // Upstream always re-analyzes before proposing temporary type corrections.
        runAnalysis(context, AnalysisSpec.normal("review_only"), false,
            this::confirmTypeAssistedPreview);
    }

    private void confirmTypeAssistedPreview(AnalysisSession session) {
        if (!sessions.isCurrent(session)) {
            return;
        }
        JsonObject proposal = session.result().getAsJsonObject("prototype_proposal");
        if (proposal == null) {
            Msg.showWarn(this, tool.getToolFrame(), "PseudoForge type-assisted preview",
                "No prototype proposal is available.");
            return;
        }
        JsonArray blockers = proposal.getAsJsonArray("blockers");
        JsonArray corrections = proposal.getAsJsonArray("corrections");
        if (blockers != null && !blockers.isEmpty()) {
            Msg.showWarn(this, tool.getToolFrame(), "PseudoForge type-assisted preview refused",
                "Validator blockers:\n" + jsonLines(blockers));
            return;
        }
        if (corrections == null || corrections.isEmpty()) {
            Msg.showInfo(this, tool.getToolFrame(), "PseudoForge type-assisted preview",
                "No eligible profile-backed parameter corrections were found.");
            return;
        }
        String prototype = proposal.get("prototype").getAsString();
        int choice = OptionDialog.showYesNoDialog(tool.getToolFrame(),
            "PseudoForge type-assisted preview",
            "Temporarily apply this prototype, re-decompile, and restore the exact signature?\n\n" +
                prototype + "\n\nCorrections:\n" + jsonLines(corrections));
        if (choice != OptionDialog.YES_OPTION || !sessions.isCurrent(session)) {
            return;
        }
        Function function = session.program().getFunctionManager().getFunctionAt(session.entryPoint());
        if (function == null) {
            Msg.showWarn(this, tool.getToolFrame(), "PseudoForge type-assisted preview",
                "The analyzed function no longer exists. Re-run analysis on the current program.");
            return;
        }
        launchTask("PseudoForge type-assisted preview", monitor -> {
            if (!sessions.isCurrent(session)) {
                throw new IllegalStateException("PseudoForge result is stale; run analysis again");
            }
            AnalysisSessionCache.CaptureState lifetime = sessions.snapshot(session.program());
            TypeAssistedPreviewService.PreviewResult result = TypeAssistedPreviewService.run(tool,
                session.program(), function, session, bridge, settings, monitor);
            if (!sessions.isOpen(lifetime)) {
                return null;
            }
            // The explicit temporary transaction changes the modification number even after restore.
            AnalysisSessionCache.CaptureState restored = sessions.snapshot(session.program());
            return () -> {
                if (!sessions.isCurrent(restored)) {
                    return;
                }
                displayedState = restored;
                resultsProvider.showResult(
                    "PseudoForge type-assisted preview: " + session.functionName(),
                    result.improvedRaw(), result.cleanedText(),
                    "Temporary prototype was decompiled and the exact signature was restored. Original: " +
                        result.originalPrototype(),
                    safeName(session.functionName()) + "-type-assisted.cleaned.cpp",
                    "side_by_side".equals(settings.previewMode()));
            };
        });
    }

    private void showSettings(boolean llmTab) {
        tool.showDialog(new SettingsDialog(settings, bridge, llmTab));
    }

    private void configureProfileDirectory() {
        String selected = OptionDialog.showInputSingleLineDialog(tool.getToolFrame(),
            "PseudoForge profile directory",
            "Profile directory (blank uses bundled/default profiles):",
            settings.profileDirectory());
        if (selected == null) {
            return;
        }
        selected = selected.trim();
        if (!selected.isBlank()) {
            try {
                if (!Files.isDirectory(Path.of(selected))) {
                    Msg.showWarn(this, tool.getToolFrame(), "PseudoForge profile directory",
                        "The selected path is not an existing directory:\n" + selected);
                    return;
                }
            }
            catch (RuntimeException error) {
                Msg.showWarn(this, tool.getToolFrame(), "PseudoForge profile directory",
                    "The selected path is invalid:\n" + selected);
                return;
            }
        }
        settings.setProfileDirectory(selected);
        Msg.showInfo(this, tool.getToolFrame(), "PseudoForge profile directory",
            selected.isBlank() ? "Bundled/default profiles selected."
                    : "Profile directory configured:\n" + selected);
    }

    private void configurePreviewMode() {
        String[] choices = { "simple", "side_by_side" };
        String selected = OptionDialog.showInputChoiceDialog(tool.getToolFrame(),
            "PseudoForge preview mode", "Preview mode:", choices, settings.previewMode(),
            OptionDialog.QUESTION_MESSAGE);
        if (selected == null) {
            return;
        }
        settings.setPreviewMode(selected);
        Msg.showInfo(this, tool.getToolFrame(), "PseudoForge preview mode",
            "Preview mode configured: " + selected);
    }

    private void showSettingsSummary() {
        Program program = currentProgram;
        launchTask("Load PseudoForge settings", monitor -> {
            JsonObject request = new JsonObject();
            request.addProperty("command", "settings_status");
            request.addProperty("profile_dir", settings.profileDirectory());
            if (program != null) {
                String executablePath = program.getExecutablePath();
                if (executablePath != null && !executablePath.isBlank()) {
                    request.addProperty("source_path", executablePath);
                }
                request.add("profile_context", GhidraCaptureService.captureProgramContext(program));
            }
            JsonObject status = bridge.invoke(request, monitor);
            String message = formatSettingsSummary(status, program);
            return () -> Msg.showInfo(this, tool.getToolFrame(), "PseudoForge settings", message);
        });
    }

    private void cancelCurrentTask() {
        boolean cancelled = cancel();
        Msg.showInfo(this, tool.getToolFrame(), "PseudoForge",
            cancelled ? "Cancellation requested. The current decompiler/provider call may finish first."
                    : "No PseudoForge operation is running.");
    }

    private void launchTask(String title, TaskWork work) {
        if (!ready || disposed) {
            return;
        }
        if (!taskRunning.compareAndSet(false, true)) {
            Msg.showInfo(this, tool.getToolFrame(), "PseudoForge",
                "Another PseudoForge analyze/export/apply operation is already running.");
            return;
        }
        Task task = new Task(title, true, false, false) {
            @Override
            public void run(TaskMonitor monitor) throws CancelledException {
                activeMonitor.set(monitor);
                Runnable completion = null;
                try {
                    if (disposed) {
                        throw new CancelledException();
                    }
                    monitor.checkCancelled();
                    completion = work.run(monitor);
                    monitor.checkCancelled();
                }
                catch (CancelledException cancelled) {
                    onEdt(() -> tool.setStatusInfo(title + " cancelled"));
                    throw cancelled;
                }
                catch (Exception error) {
                    onEdt(() -> showError(title + " failed", error));
                }
                finally {
                    activeMonitor.compareAndSet(monitor, null);
                    taskRunning.set(false);
                    onEdt(() -> tool.contextChanged(null));
                }
                // Follow-up actions may start another task, so release the operation gate first.
                if (completion != null) {
                    onEdt(completion);
                }
            }
        };
        new TaskLauncher(task, tool.getToolFrame());
        tool.contextChanged(null);
    }

    private void showError(String title, Throwable error) {
        Msg.showError(this, tool.getToolFrame(), title, error.getMessage(), error);
    }

    private void onEdt(Runnable work) {
        Runnable guarded = () -> {
            if (!disposed) {
                work.run();
            }
        };
        if (SwingUtilities.isEventDispatchThread()) {
            guarded.run();
        }
        else {
            SwingUtilities.invokeLater(guarded);
        }
    }

    private void clearStaleDisplay() {
        if (displayedState != null && !sessions.isCurrent(displayedState)) {
            displayedState = null;
            resultsProvider.clearResult();
        }
    }

    private Function functionForContext(ActionContext context) {
        if (context instanceof DecompilerActionContext decompilerContext &&
            decompilerContext.getFunction() != null) {
            return decompilerContext.getFunction();
        }
        if (currentProgram == null || currentLocation == null || currentLocation.getAddress() == null) {
            return null;
        }
        return currentProgram.getFunctionManager().getFunctionContaining(currentLocation.getAddress());
    }

    private CursorCase cursorCase(ActionContext context) {
        if (!(context instanceof DecompilerActionContext decompilerContext)) {
            return new CursorCase(null, cursorAddress(context), 0);
        }
        int line = decompilerContext.getLineNumber();
        ClangCaseToken caseToken = nearestCaseToken(decompilerContext.getCCodeModel(), line, null);
        if (caseToken != null) {
            return new CursorCase(caseToken.getScalar() == null ? null
                    : caseToken.getScalar().getValue(), caseToken.getMinAddress(), line);
        }
        ClangToken token = decompilerContext.getTokenAtCursor();
        return new CursorCase(null, token == null ? null : token.getMinAddress(), line);
    }

    private static ClangCaseToken nearestCaseToken(ClangNode node, int line,
            ClangCaseToken currentBest) {
        ClangCaseToken best = currentBest;
        if (node instanceof ClangCaseToken candidate) {
            int candidateLine = candidate.getLineParent() == null ? 0
                    : candidate.getLineParent().getLineNumber();
            int bestLine = best == null || best.getLineParent() == null ? -1
                    : best.getLineParent().getLineNumber();
            if ((line <= 0 || candidateLine <= line) && candidateLine >= bestLine) {
                best = candidate;
            }
        }
        if (node instanceof ClangTokenGroup group) {
            for (ClangNode child : group) {
                best = nearestCaseToken(child, line, best);
            }
        }
        return best;
    }

    private Address cursorAddress(ActionContext context) {
        if (context instanceof DecompilerActionContext decompilerContext) {
            ClangToken token = decompilerContext.getTokenAtCursor();
            if (token != null && token.getMinAddress() != null) {
                return token.getMinAddress();
            }
        }
        return currentLocation == null ? null : currentLocation.getAddress();
    }

    private static Long resolveCaseFromText(String text, int lineNumber) {
        if (lineNumber <= 0) {
            return null;
        }
        String[] lines = (text == null ? "" : text).split("\\R", -1);
        int start = Math.min(lines.length - 1, lineNumber - 1);
        for (int index = start; index >= 0; index--) {
            Matcher matcher = CASE_LABEL.matcher(lines[index]);
            if (matcher.find()) {
                return parseIntegerLiteral(matcher.group(1));
            }
        }
        return null;
    }

    private Long askCaseValue() {
        String input = OptionDialog.showInputSingleLineDialog(tool.getToolFrame(),
            "PseudoForge selector value", "C integer literal (for example 0x222000):", "0x222000");
        if (input == null) {
            return null;
        }
        Long value = parseIntegerLiteral(input);
        if (value == null) {
            Msg.showWarn(this, tool.getToolFrame(), "Invalid selector value",
                "Enter a decimal or hexadecimal C integer literal.");
        }
        return value;
    }

    private static Long parseIntegerLiteral(String input) {
        if (input == null) {
            return null;
        }
        String cleaned = input.trim().replace("'", "");
        while (cleaned.startsWith("(") && cleaned.endsWith(")")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1).trim();
        }
        cleaned = cleaned.replaceFirst("(?i)(ui64|i64|ull|llu|ll|ul|lu|u|l)$", "");
        try {
            boolean negative = cleaned.startsWith("-");
            boolean positive = cleaned.startsWith("+");
            String magnitude = negative || positive ? cleaned.substring(1) : cleaned;
            int radix = 10;
            if (magnitude.startsWith("0x") || magnitude.startsWith("0X")) {
                radix = 16;
                magnitude = magnitude.substring(2);
            }
            BigInteger value = new BigInteger(magnitude, radix);
            value = negative ? value.negate() : value;
            BigInteger minimum = BigInteger.valueOf(Long.MIN_VALUE);
            BigInteger maximum = BigInteger.ONE.shiftLeft(Long.SIZE).subtract(BigInteger.ONE);
            if (value.compareTo(minimum) < 0 || value.compareTo(maximum) > 0) {
                return null;
            }
            return value.longValue();
        }
        catch (RuntimeException error) {
            return null;
        }
    }

    private Integer askHelperDepth() {
        String[] choices = { "2", "3", "4" };
        String selected = OptionDialog.showInputChoiceDialog(tool.getToolFrame(),
            "PseudoForge helper depth", "Maximum helper-call depth:", choices,
            Integer.toString(settings.helperDepth()), OptionDialog.QUESTION_MESSAGE);
        return selected == null ? null : Integer.valueOf(selected);
    }

    private String chooseProjectionPolicy() {
        String[] choices = { "review_only", "balanced", "aggressive_preview" };
        return OptionDialog.showInputChoiceDialog(tool.getToolFrame(),
            "PseudoForge projection policy",
            "Choose how strongly validated preview-only semantic rewrites are projected:",
            choices, "balanced", OptionDialog.QUESTION_MESSAGE);
    }

    private String formatSettingsSummary(JsonObject status, Program program) {
        JsonArray profiles = status.getAsJsonArray("active_profiles");
        JsonArray packs = status.getAsJsonArray("available_domain_packs");
        JsonArray warnings = status.getAsJsonArray("profile_warnings");
        JsonObject target = status.getAsJsonObject("target_context");
        return "PseudoForge settings\n" +
            "Port version: " + PseudoForgeVersion.PORT_VERSION + "\n" +
            "Bundled engine: " + text(status, "pseudoforge_version") + "\n" +
            "Ghidra: " + Application.getApplicationVersion() + " (target " +
                PseudoForgeVersion.TARGET_GHIDRA_VERSION + ")\n" +
            "Python: " + settings.pythonExecutable() + "\n" +
            "Configured profile directory: " + (settings.profileDirectory().isBlank()
                    ? "bundled/default" : settings.profileDirectory()) + "\n" +
            "Active profile root: " + text(status, "profile_root") + "\n" +
            "Loaded profiles: " + (profiles == null ? 0 : profiles.size()) + "\n" +
            "Available domain packs: " + (packs == null ? 0 : packs.size()) + "\n" +
            "Profile warnings: " + (warnings == null ? 0 : warnings.size()) + "\n" +
            "Program: " + (program == null ? "(none)" : program.getName()) + "\n" +
            "Target image/arch: " + objectText(target, "image_name") + " / " +
                objectText(target, "architecture") + "\n" +
            "Target family: " + objectText(target, "target_family") + "\n" +
            "Projection policy (last Analyze selection): " + settings.projectionPolicy() + "\n" +
            "Preview: " + settings.previewMode() + "\n" +
            "Helper depth: " + settings.helperDepth() + "\n" +
            "LLM rename assist: " + (settings.llmEnabled() ? "enabled" : "disabled") + "\n" +
            "LLM provider/model: " + settings.llmProvider() + " / " + settings.llmModel() + "\n" +
            "LLM credential: " + settings.maskedApiKey();
    }

    private static String text(JsonObject object, String key) {
        return object != null && object.has(key) && !object.get(key).isJsonNull()
                ? object.get(key).getAsString() : "(missing)";
    }

    private static String objectText(JsonObject object, String key) {
        String value = text(object, key);
        return value.isBlank() ? "(missing)" : value;
    }

    private ArtifactPaths artifactPaths(Program program) throws Exception {
        String executable = program.getExecutablePath();
        Path target = null;
        if (executable != null && !executable.isBlank()) {
            try {
                Path candidate = Path.of(executable).toAbsolutePath().normalize();
                if (candidate.getParent() != null && Files.isDirectory(candidate.getParent()) &&
                    Files.isWritable(candidate.getParent())) {
                    target = candidate;
                }
            }
            catch (RuntimeException ignored) {
                // Fall through to Ghidra's user settings directory.
            }
        }
        if (target == null) {
            Path base = Application.getUserSettingsDirectory().toPath().resolve("pseudoforge")
                    .resolve(safeName(program.getName()));
            Files.createDirectories(base);
            target = base.resolve(program.getName());
        }
        String name = target.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        Path forge = target.resolveSibling(stem + ".forge");
        Path output = target.getParent().resolve("pseudoforge_out");
        return new ArtifactPaths(target, forge, output);
    }

    private AnalysisSession sessionFor(Program program, Address entry) {
        return disposed ? null : sessions.get(program, entry);
    }

    private static int size(JsonObject object, String member) {
        return object != null && object.has(member) && object.get(member).isJsonArray()
                ? object.getAsJsonArray(member).size() : 0;
    }

    private static String jsonLines(JsonArray values) {
        List<String> lines = new ArrayList<>();
        if (values != null) {
            for (JsonElement value : values) {
                lines.add("- " + value.getAsString());
            }
        }
        return String.join("\n", lines);
    }

    private static String formatArtifacts(JsonObject artifacts) {
        List<String> lines = new ArrayList<>();
        for (Map.Entry<String, JsonElement> entry : artifacts.entrySet()) {
            lines.add(entry.getKey() + ": " + entry.getValue().getAsString());
        }
        return String.join("\n", lines);
    }

    private static String safeName(String value) {
        String result = value == null ? "function" : value.replaceAll("[^A-Za-z0-9_.-]+", "_");
        return result.isBlank() ? "function" : result;
    }

    @FunctionalInterface
    private interface TaskWork {
        Runnable run(TaskMonitor monitor) throws Exception;
    }

    private record CursorCase(Long value, Address entry, int line) {
    }

    private record ArtifactPaths(Path targetPath, Path forgePath, Path outputDirectory) {
    }

    private record AnalysisOutcome(AnalysisSession session, Long commandValue) {
    }

    private record AnalysisSpec(boolean export, boolean focused, String projectionPolicy,
            Long commandValue, Address focusedEntry, int cursorLine, int helperDepth,
            String reportKind) {
        static AnalysisSpec normal(String policy) {
            return new AnalysisSpec(false, false, policy, null, null, 0, 1, "");
        }

        static AnalysisSpec export(String policy) {
            return new AnalysisSpec(true, false, policy, null, null, 0, 1, "");
        }

        static AnalysisSpec focused(String policy, Long value, Address entry, int line,
                int depth, String reportKind) {
            return new AnalysisSpec(false, true, policy, value, entry, line, depth, reportKind);
        }
    }
}
