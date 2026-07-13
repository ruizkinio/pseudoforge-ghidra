package pseudoforge.ghidra;

import com.google.gson.JsonObject;

import java.util.ArrayList;
import java.util.List;

import javax.swing.SwingUtilities;

import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.services.DataTypeManagerService;
import ghidra.app.util.cparser.C.CParserUtils;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.ServiceProvider;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

/** Transactionally applies a profile-backed prototype, decompiles, then restores the snapshot. */
public final class TypeAssistedPreviewService {
    private TypeAssistedPreviewService() {
    }

    public static PreviewResult run(PluginTool tool, Program program, Function function,
            AnalysisSession session, EngineBridge bridge, PseudoForgeSettings settings,
            TaskMonitor monitor) throws Exception {
        return runInternal(tool, program, function, session, bridge,
            settings.engineOptions().deepCopy(), settings.decompilerTimeoutSeconds(), monitor);
    }

    /** Headless-testable entry point using the same transaction and restoration implementation. */
    public static PreviewResult runHeadless(Program program, Function function,
            AnalysisSession session, EngineBridge bridge, JsonObject engineOptions,
            int decompilerTimeoutSeconds, TaskMonitor monitor) throws Exception {
        return runInternal(null, program, function, session, bridge, engineOptions,
            decompilerTimeoutSeconds, monitor);
    }

    private static PreviewResult runInternal(ServiceProvider serviceProvider, Program program,
            Function function, AnalysisSession session, EngineBridge bridge,
            JsonObject suppliedEngineOptions, int decompilerTimeoutSeconds,
            TaskMonitor monitor) throws Exception {
        if (program == null || function == null ||
            !session.matches(program, function.getEntryPoint())) {
            throw new IllegalStateException(
                "Current function no longer matches the analyzed PseudoForge session");
        }
        if (program.getCurrentTransactionInfo() != null) {
            throw new IllegalStateException(
                "PseudoForge type-assisted preview refused while another Ghidra transaction is active");
        }
        JsonObject proposal = session.result().getAsJsonObject("prototype_proposal");
        if (proposal == null) {
            throw new IllegalStateException("Analysis did not produce a prototype proposal");
        }
        if (proposal.has("blockers") && proposal.getAsJsonArray("blockers").size() != 0) {
            throw new IllegalStateException("Prototype proposal is blocked: " +
                proposal.getAsJsonArray("blockers"));
        }
        String prototype = proposal.has("prototype") ? proposal.get("prototype").getAsString() : "";
        if (prototype.isBlank()) {
            throw new IllegalStateException("Prototype proposal is empty");
        }

        monitor.checkCancelled();
        FunctionDefinitionDataType signature = serviceProvider == null
                ? CParserUtils.parseSignature((DataTypeManagerService) null, program, prototype)
                : CParserUtils.parseSignature(serviceProvider, program, prototype);
        if (signature == null) {
            throw new IllegalStateException(
                "Ghidra could not parse the proposed prototype. Load the relevant WDK/data types first.");
        }

        FunctionSignatureSnapshot original = FunctionSignatureSnapshot.capture(function);
        String originalPrototype = original.prototype();
        JsonObject response = null;
        String improvedRaw = "";
        int transaction = program.startTransaction("PseudoForge temporary type-assisted preview");
        boolean restoreApplied = false;
        Throwable restoreFailure = null;
        try {
            monitor.setMessage("Applying temporary profile-backed prototype");
            ApplyFunctionSignatureCmd command = new ApplyFunctionSignatureCmd(
                function.getEntryPoint(), signature, SourceType.USER_DEFINED);
            if (!command.applyTo(program, monitor)) {
                throw new IllegalStateException("Ghidra rejected temporary prototype: " +
                    command.getStatusMsg());
            }
            program.flushEvents();

            GhidraCaptureService captureService =
                new GhidraCaptureService(decompilerTimeoutSeconds);
            GhidraCaptureService.CaptureBundle improved =
                captureService.capture(program, function, null, null, 1, false, monitor);
            improvedRaw = improved.rawText();

            JsonObject request = new JsonObject();
            request.addProperty("command", "analyze");
            request.add("capture", improved.capture());
            request.add("helper_captures", improved.helperCaptures());
            request.add("helper_capture_ledger", improved.helperCaptureLedger());
            request.add("disasm_slices", improved.disasmSlices());
            JsonObject options = suppliedEngineOptions == null ? new JsonObject()
                    : suppliedEngineOptions.deepCopy();
            JsonObject llm = options.has("llm") && options.get("llm").isJsonObject()
                    ? options.getAsJsonObject("llm") : new JsonObject();
            llm.addProperty("enabled", false);
            options.add("llm", llm);
            options.addProperty("force_deterministic", true);
            options.addProperty("projection_policy", session.result().getAsJsonObject("plan")
                    .has("projection_policy")
                            ? session.result().getAsJsonObject("plan")
                                    .get("projection_policy").getAsString()
                            : "review_only");
            request.add("options", options);
            response = bridge.invoke(request, monitor);
        }
        finally {
            // Restore explicitly inside the same transaction, matching upstream's
            // apply/re-decompile/restore behavior. Commit only the net-restored state;
            // if restoration fails, abort the entire transaction as a final safety net.
            try {
                original.restore(function);
                restoreApplied = true;
            }
            catch (Throwable error) {
                restoreFailure = error;
            }
            program.endTransaction(transaction, restoreApplied);
            program.flushEvents();
            if (!SwingUtilities.isEventDispatchThread()) {
                SwingUtilities.invokeAndWait(() -> {
                    // Event-queue barrier only.
                });
            }
            program.getFunctionManager().invalidateCache(true);
            if (!restoreApplied) {
                throw new IllegalStateException(
                    "Could not restore the original function prototype; the temporary " +
                        "transaction was aborted",
                    restoreFailure);
            }
        }

        // Re-resolve the database-backed Function after the net-restored transaction.
        Function restoredFunction =
            program.getFunctionManager().getFunctionAt(function.getEntryPoint());
        if (restoredFunction == null) {
            throw new IllegalStateException("Function disappeared after temporary type restoration");
        }
        String restoredPrototype = restoredFunction.getPrototypeString(false, true);
        String mismatch = original.mismatch(restoredFunction);
        if (!mismatch.isEmpty()) {
            throw new IllegalStateException(
                "Temporary type transaction restored the visible prototype, but the full Ghidra " +
                    "signature state differs from the preflight snapshot (" + mismatch + "). " +
                    "Before: " + originalPrototype + " After: " + restoredPrototype);
        }
        if (response == null) {
            throw new IllegalStateException("Type-assisted analysis produced no response");
        }
        return new PreviewResult(prototype, originalPrototype, restoredPrototype, improvedRaw,
            response.get("cleaned_text").getAsString(), response);
    }

    private static String normalize(String value) {
        return value == null ? "" : value.replaceAll("\\s+", " ").trim();
    }

    /** Exact database state needed to make a temporary signature genuinely non-persistent. */
    private record FunctionSignatureSnapshot(String prototype, String functionName,
            SourceType functionNameSource, SourceType signatureSource, String callingConvention,
            boolean customStorage, boolean varArgs, boolean noReturn, boolean inline,
            int stackPurgeSize, ParameterState returnValue, List<ParameterState> parameters) {

        static FunctionSignatureSnapshot capture(Function function) {
            List<ParameterState> parameters = new ArrayList<>();
            for (Parameter parameter : function.getParameters()) {
                if (!parameter.isAutoParameter()) {
                    parameters.add(ParameterState.capture(parameter));
                }
            }
            return new FunctionSignatureSnapshot(
                function.getPrototypeString(false, true),
                function.getName(), function.getSymbol().getSource(), function.getSignatureSource(),
                function.getCallingConventionName(), function.hasCustomVariableStorage(),
                function.hasVarArgs(), function.hasNoReturn(), function.isInline(),
                function.getStackPurgeSize(), ParameterState.capture(function.getReturn()),
                List.copyOf(parameters));
        }

        void restore(Function function) throws Exception {
            Program program = function.getProgram();
            List<ParameterImpl> restoredParameters = new ArrayList<>();
            for (ParameterState parameter : parameters) {
                restoredParameters.add(parameter.asParameter(program, customStorage));
            }
            ReturnParameterImpl restoredReturn = returnValue.asReturnParameter(program, customStorage);
            function.updateFunction(callingConvention, restoredReturn, restoredParameters,
                customStorage ? FunctionUpdateType.CUSTOM_STORAGE
                        : FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,
                false, signatureSource);
            function.setVarArgs(varArgs);
            function.setNoReturn(noReturn);
            function.setInline(inline);
            function.setStackPurgeSize(stackPurgeSize);
            if (function.getReturn().getSource() != returnValue.source()) {
                function.getReturn().setDataType(returnValue.formalType(), returnValue.source());
            }
            if (!functionName.equals(function.getName())) {
                function.setName(functionName, functionNameSource);
            }

            Parameter[] databaseParameters = function.getParameters();
            int stateIndex = 0;
            for (Parameter databaseParameter : databaseParameters) {
                if (databaseParameter.isAutoParameter()) {
                    continue;
                }
                ParameterState state = parameters.get(stateIndex++);
                state.restoreMetadata(databaseParameter);
            }
        }

        String mismatch(Function function) {
            if (!normalize(prototype).equals(
                    normalize(function.getPrototypeString(false, true)))) {
                return "prototype";
            }
            if (!functionName.equals(function.getName()) ||
                    functionNameSource != function.getSymbol().getSource()) {
                return "function name/source";
            }
            if (signatureSource != function.getSignatureSource()) {
                return "signature source";
            }
            if (!callingConvention.equals(function.getCallingConventionName())) {
                return "calling convention";
            }
            if (customStorage != function.hasCustomVariableStorage()) {
                return "custom-storage mode";
            }
            if (varArgs != function.hasVarArgs() || noReturn != function.hasNoReturn() ||
                    inline != function.isInline()) {
                return "function flags";
            }
            if (stackPurgeSize != function.getStackPurgeSize()) {
                return "stack purge size";
            }
            String returnMismatch = returnValue.mismatch(function.getReturn(), true);
            if (!returnMismatch.isEmpty()) {
                return "return " + returnMismatch;
            }
            List<Parameter> current = new ArrayList<>();
            for (Parameter parameter : function.getParameters()) {
                if (!parameter.isAutoParameter()) {
                    current.add(parameter);
                }
            }
            if (current.size() != parameters.size()) {
                return "parameter count";
            }
            for (int index = 0; index < parameters.size(); index++) {
                String parameterMismatch = parameters.get(index).mismatch(
                    current.get(index), true);
                if (!parameterMismatch.isEmpty()) {
                    return "parameter " + index + " " + parameterMismatch;
                }
            }
            return "";
        }
    }

    private record ParameterState(String name, SourceType source, String comment,
            ghidra.program.model.data.DataType formalType, VariableStorage storage) {

        static ParameterState capture(Parameter parameter) {
            return new ParameterState(parameter.getName(), parameter.getSource(),
                parameter.getComment(), parameter.getFormalDataType(),
                parameter.getVariableStorage());
        }

        ParameterImpl asParameter(Program program, boolean preserveStorage) throws Exception {
            String appliedName = source == SourceType.DEFAULT ? null : name;
            VariableStorage appliedStorage = preserveStorage
                    ? storage.clone(program) : VariableStorage.UNASSIGNED_STORAGE;
            ParameterImpl result = new ParameterImpl(appliedName, formalType,
                appliedStorage, program, source);
            result.setComment(comment);
            return result;
        }

        ReturnParameterImpl asReturnParameter(Program program, boolean preserveStorage)
                throws Exception {
            return preserveStorage
                    ? new ReturnParameterImpl(formalType, storage.clone(program), true, program)
                    : new ReturnParameterImpl(formalType, program);
        }

        void restoreMetadata(Parameter parameter) throws Exception {
            if (source == SourceType.DEFAULT) {
                parameter.setName(null, SourceType.DEFAULT);
            }
            else if (!name.equals(parameter.getName()) || source != parameter.getSource()) {
                parameter.setName(name, source);
            }
            parameter.setComment(comment);
        }

        String mismatch(Parameter parameter, boolean compareStorage) {
            if (!name.equals(parameter.getName()) || source != parameter.getSource()) {
                return "name/source";
            }
            if (!java.util.Objects.equals(comment, parameter.getComment())) {
                return "comment";
            }
            if (!formalType.isEquivalent(parameter.getFormalDataType())) {
                return "type";
            }
            if (compareStorage && !storage.equals(parameter.getVariableStorage())) {
                return "storage";
            }
            return "";
        }
    }

    public record PreviewResult(String proposedPrototype, String originalPrototype,
            String restoredPrototype, String improvedRaw, String cleanedText, JsonObject response) {
    }
}
