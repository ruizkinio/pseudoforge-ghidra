// Runtime verification of PseudoForge's Ghidra capture, rename, and restoration paths.
//@category PseudoForge

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Parameter;
import pseudoforge.ghidra.AnalysisSession;
import pseudoforge.ghidra.EngineBridge;
import pseudoforge.ghidra.GhidraCaptureService;
import pseudoforge.ghidra.RenameApplier;
import pseudoforge.ghidra.TypeAssistedPreviewService;

public class PseudoForgeVerification extends GhidraScript {
    @Override
    public void run() throws Exception {
        Config config = Config.parse(getScriptArgs());
        // FlatProgramAPI wraps scripts in a transaction. End that wrapper so the plugin's
        // explicit transactions are outermost, exactly as they are in a CodeBrowser task.
        end(true);
        Function function = findFunction(config.functionName());
        if (function == null) {
            throw new IllegalStateException("Function not found: " + config.functionName());
        }
        if (config.customStorage()) {
            int transaction = currentProgram.startTransaction(
                "Enable custom storage for PseudoForge verification");
            boolean commit = false;
            try {
                function.setCustomVariableStorage(true);
                commit = true;
            }
            finally {
                currentProgram.endTransaction(transaction, commit);
            }
            require(function.hasCustomVariableStorage(),
                "Could not enable custom variable storage for verification");
        }
        String originalStorageState = signatureStorage(function);

        JsonObject report = new JsonObject();
        report.addProperty("program", currentProgram.getName());
        report.addProperty("function", function.getName());
        report.addProperty("entry", function.getEntryPoint().toString());

        GhidraCaptureService captureService = new GhidraCaptureService(60);
        GhidraCaptureService.DecompiledCapture captured =
            captureService.decompile(currentProgram, function, true, monitor);
        JsonObject payload = captured.payload();
        JsonArray locals = payload.getAsJsonArray("lvars");
        JsonObject ir = payload.getAsJsonObject("ir_evidence");
        require(!captured.pseudocode().isBlank(), "Ghidra decompiler returned empty pseudocode");
        require(locals != null && !locals.isEmpty(), "Capture has no locals or parameters");
        require(ir != null && ir.get("available").getAsBoolean(), "High P-code evidence unavailable");
        report.addProperty("capture_ok", true);
        report.addProperty("captured_variables", locals.size());
        report.addProperty("captured_calls", payload.getAsJsonArray("calls").size());

        JsonObject parameter = firstParameter(locals);
        require(parameter != null, "Verification function has no captured parameter");
        int parameterIndex = parameter.get("index").getAsInt();
        String oldName = parameter.get("name").getAsString();
        String verificationName = uniqueName(locals, "pf_verify_" + oldName);

        JsonObject baseResult = baseResult();
        AnalysisSession renameSession = new AnalysisSession(currentProgram, function.getEntryPoint(),
            function.getName(), "verification", captured.pseudocode(), captured.pseudocode(),
            "verification", "", baseResult);
        JsonObject rename = new JsonObject();
        rename.addProperty("old", oldName);
        rename.addProperty("new", verificationName);
        rename.addProperty("kind", "arg");
        rename.addProperty("identity", parameter.get("identity").getAsString());
        rename.addProperty("apply", true);

        boolean renameApplied = false;
        try {
            RenameApplier.ApplyResult applied = RenameApplier.apply(currentProgram, function,
                renameSession, List.of(rename), captureService, monitor);
            require(applied.applied().size() == 1,
                "Rename was not applied: " + String.join("; ", applied.rejected()));
            Parameter databaseParameter = function.getParameter(parameterIndex);
            require(databaseParameter != null && verificationName.equals(databaseParameter.getName()),
                "Committed parameter rename is not visible in the program database");
            renameApplied = true;
            report.addProperty("rename_transaction_ok", true);
        }
        finally {
            if (renameApplied) {
                require(currentProgram.canUndo(),
                    "Ghidra did not expose the committed parameter rename for undo");
                currentProgram.undo();
            }
        }
        require(oldName.equals(function.getParameter(parameterIndex).getName()),
            "Verification parameter name was not restored");
        report.addProperty("rename_restore_ok", true);

        GhidraCaptureService.DecompiledCapture localCapture =
            captureService.decompile(currentProgram, function, true, monitor);
        JsonObject localVariable = firstLocal(localCapture.payload().getAsJsonArray("lvars"));
        if (localVariable != null) {
            String oldLocalName = localVariable.get("name").getAsString();
            String newLocalName = uniqueName(
                localCapture.payload().getAsJsonArray("lvars"), "pf_verify_" + oldLocalName);
            JsonObject localRename = rename(localVariable, oldLocalName, newLocalName, "lvar");
            AnalysisSession localSession = session(function, localCapture, baseResult());
            boolean localApplied = false;
            boolean localRestored = false;
            try {
                RenameApplier.ApplyResult applied = RenameApplier.apply(currentProgram, function,
                    localSession, List.of(localRename), captureService, monitor);
                require(applied.applied().size() == 1,
                    "Local rename was not applied: " + String.join("; ", applied.rejected()));
                localApplied = true;

                GhidraCaptureService.DecompiledCapture renamedLocalCapture =
                    captureService.decompile(currentProgram, function, true, monitor);
                JsonObject renamedLocal = variableNamed(
                    renamedLocalCapture.payload().getAsJsonArray("lvars"), newLocalName);
                require(renamedLocal != null,
                    "Committed local rename is not visible after re-decompile");
                require(currentProgram.canUndo(),
                    "Ghidra did not expose the committed local rename for undo");
                currentProgram.undo();
                localRestored = true;
            }
            finally {
                if (localApplied && !localRestored) {
                    require(currentProgram.canUndo(),
                        "Emergency local-name restoration cannot undo the rename transaction");
                    currentProgram.undo();
                }
            }
            GhidraCaptureService.DecompiledCapture restoredLocalCapture =
                captureService.decompile(currentProgram, function, true, monitor);
            require(variableNamed(restoredLocalCapture.payload().getAsJsonArray("lvars"),
                oldLocalName) != null, "Original local name is not visible after restoration");
            report.addProperty("local_rename_transaction_ok", true);
            report.addProperty("local_rename_restore_ok", true);
        }
        else {
            report.addProperty("local_rename_skipped", "function has no decompiler local");
        }

        String originalPrototype = function.getPrototypeString(false, true);
        String proposedPrototype = temporaryPrototype(originalPrototype, function.getName());
        JsonObject typeResult = baseResult();
        JsonObject proposal = new JsonObject();
        proposal.addProperty("prototype", proposedPrototype);
        proposal.add("blockers", new JsonArray());
        JsonArray corrections = new JsonArray();
        corrections.add("runtime verification return type");
        proposal.add("corrections", corrections);
        typeResult.add("prototype_proposal", proposal);
        AnalysisSession typeSession = new AnalysisSession(currentProgram, function.getEntryPoint(),
            function.getName(), "verification", captured.pseudocode(), captured.pseudocode(),
            "verification", "", typeResult);

        JsonObject options = new JsonObject();
        options.addProperty("profile_dir", "");
        options.addProperty("projection_policy", "review_only");
        JsonObject llm = new JsonObject();
        llm.addProperty("enabled", false);
        options.add("llm", llm);

        EngineBridge bridge = new EngineBridge(config.pythonExecutable());
        try {
            TypeAssistedPreviewService.PreviewResult preview =
                TypeAssistedPreviewService.runHeadless(currentProgram, function, typeSession,
                    bridge, options, 60, monitor);
            require(!preview.improvedRaw().isBlank(), "Temporary re-decompile returned no text");
            require(normalize(originalPrototype).equals(normalize(preview.restoredPrototype())),
                "Successful type preview did not restore the original prototype");
            report.addProperty("type_preview_restore_ok", true);
        }
        finally {
            bridge.cancel();
        }

        function = currentProgram.getFunctionManager().getFunctionAt(function.getEntryPoint());
        require(function != null, "Function disappeared after successful restoration");

        boolean expectedFailure = false;
        EngineBridge failingBridge = new EngineBridge(config.missingPythonExecutable());
        try {
            TypeAssistedPreviewService.runHeadless(currentProgram, function, typeSession,
                failingBridge, options, 60, monitor);
        }
        catch (Exception expected) {
            expectedFailure = true;
        }
        finally {
            failingBridge.cancel();
        }
        require(expectedFailure, "Forced worker failure did not fail as expected");
        Function restoredAfterFailure =
            currentProgram.getFunctionManager().getFunctionAt(function.getEntryPoint());
        require(restoredAfterFailure != null && normalize(originalPrototype).equals(
            normalize(restoredAfterFailure.getPrototypeString(false, true))),
            "Failed type preview did not restore the original prototype");
        report.addProperty("failure_path_restore_ok", true);
        require(originalStorageState.equals(signatureStorage(restoredAfterFailure)),
            "Type preview changed calling convention or parameter/return storage");
        if (config.customStorage()) {
            require(restoredAfterFailure.hasCustomVariableStorage(),
                "Type preview disabled custom variable storage");
            report.addProperty("custom_storage_restore_ok", true);
        }
        report.addProperty("ok", true);

        if (config.reportPath() != null) {
            Files.createDirectories(config.reportPath().toAbsolutePath().getParent());
            Files.writeString(config.reportPath(),
                new GsonBuilder().setPrettyPrinting().create().toJson(report) + "\n",
                StandardCharsets.UTF_8);
        }
        println("PseudoForge verification complete: " + report);
    }

    private Function findFunction(String name) {
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            Function function = functions.next();
            if (name.equals(function.getName())) {
                return function;
            }
        }
        return null;
    }

    private static JsonObject firstParameter(JsonArray variables) {
        for (var element : variables) {
            JsonObject variable = element.getAsJsonObject();
            if (variable.has("is_arg") && variable.get("is_arg").getAsBoolean()) {
                return variable;
            }
        }
        return null;
    }

    private static JsonObject firstLocal(JsonArray variables) {
        for (var element : variables) {
            JsonObject variable = element.getAsJsonObject();
            if ((!variable.has("is_arg") || !variable.get("is_arg").getAsBoolean()) &&
                    "buffer".equals(variable.get("name").getAsString())) {
                return variable;
            }
        }
        for (var element : variables) {
            JsonObject variable = element.getAsJsonObject();
            String location = variable.has("location")
                    ? variable.get("location").getAsString().toLowerCase() : "";
            if ((!variable.has("is_arg") || !variable.get("is_arg").getAsBoolean()) &&
                    location.contains("stack")) {
                return variable;
            }
        }
        for (var element : variables) {
            JsonObject variable = element.getAsJsonObject();
            if (!variable.has("is_arg") || !variable.get("is_arg").getAsBoolean()) {
                return variable;
            }
        }
        return null;
    }

    private static JsonObject variableNamed(JsonArray variables, String name) {
        for (var element : variables) {
            JsonObject variable = element.getAsJsonObject();
            if (name.equals(variable.get("name").getAsString())) {
                return variable;
            }
        }
        return null;
    }

    private static JsonObject rename(JsonObject variable, String oldName, String newName,
            String kind) {
        JsonObject result = new JsonObject();
        result.addProperty("old", oldName);
        result.addProperty("new", newName);
        result.addProperty("kind", kind);
        result.addProperty("identity", variable.get("identity").getAsString());
        result.addProperty("apply", true);
        return result;
    }

    private AnalysisSession session(Function function,
            GhidraCaptureService.DecompiledCapture capture, JsonObject result) {
        return new AnalysisSession(currentProgram, function.getEntryPoint(), function.getName(),
            "verification", capture.pseudocode(), capture.pseudocode(), "verification", "", result);
    }

    private static String uniqueName(JsonArray variables, String base) {
        List<String> names = new ArrayList<>();
        for (var element : variables) {
            names.add(element.getAsJsonObject().get("name").getAsString());
        }
        String result = base.replaceAll("[^A-Za-z0-9_]", "_");
        while (names.contains(result)) {
            result += "_x";
        }
        return result;
    }

    private static JsonObject baseResult() {
        JsonObject result = new JsonObject();
        JsonObject plan = new JsonObject();
        plan.addProperty("projection_policy", "review_only");
        result.add("plan", plan);
        return result;
    }

    private static String temporaryPrototype(String original, String functionName) {
        String expression = "^.*?\\s+" + Pattern.quote(functionName) + "\\s*\\(";
        String replaced = original.replaceFirst(expression, "long " + functionName + "(");
        require(!replaced.equals(original), "Could not construct temporary verification prototype");
        return replaced;
    }

    private static String normalize(String value) {
        return value == null ? "" : value.replaceAll("\\s+", " ").trim();
    }

    private static String signatureStorage(Function function) {
        StringBuilder result = new StringBuilder();
        result.append(function.hasCustomVariableStorage()).append('|')
                .append(function.getCallingConventionName()).append('|')
                .append(function.getSignatureSource()).append('|')
                .append(function.getStackPurgeSize()).append('|')
                .append(function.getReturn().getFormalDataType().getPathName()).append('@')
                .append(function.getReturn().getVariableStorage());
        for (Parameter parameter : function.getParameters()) {
            result.append('|').append(parameter.getName()).append(':')
                    .append(parameter.getSource()).append(':')
                    .append(parameter.getFormalDataType().getPathName()).append('@')
                    .append(parameter.getVariableStorage());
        }
        return result.toString();
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }

    private record Config(String functionName, String pythonExecutable,
            String missingPythonExecutable, Path reportPath, boolean customStorage) {
        static Config parse(String[] args) {
            String function = "DriverDispatch";
            String python = System.getProperty("os.name", "").toLowerCase().contains("win")
                    ? "py" : "python3";
            String missingPython = System.getProperty("os.name", "").toLowerCase().contains("win")
                    ? "Z:\\definitely-missing\\pseudoforge-python.exe"
                    : "/definitely/missing/pseudoforge-python";
            Path report = null;
            boolean customStorage = false;
            for (String argument : args) {
                if (argument.startsWith("--function=")) {
                    function = argument.substring("--function=".length());
                }
                else if (argument.startsWith("--python=")) {
                    python = argument.substring("--python=".length());
                }
                else if (argument.startsWith("--report=")) {
                    report = Path.of(argument.substring("--report=".length())).toAbsolutePath();
                }
                else if ("--custom-storage".equals(argument)) {
                    customStorage = true;
                }
                else {
                    throw new IllegalArgumentException("Unknown verification option: " + argument);
                }
            }
            return new Config(function, python, missingPython, report, customStorage);
        }
    }
}
