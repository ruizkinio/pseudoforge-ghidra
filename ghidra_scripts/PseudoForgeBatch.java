// Analyze already-auto-analyzed functions with PseudoForge in Ghidra headless mode.
//@category PseudoForge

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import pseudoforge.ghidra.EngineBridge;
import pseudoforge.ghidra.GhidraCaptureService;

public class PseudoForgeBatch extends GhidraScript {
    private static final Gson GSON = new Gson();

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            throw new IllegalStateException("PseudoForgeBatch requires an open program");
        }
        Config config = Config.parse(getScriptArgs(), currentProgram.getName(),
            currentProgram.getExecutablePath());
        Files.createDirectories(config.outputDirectory());
        Files.deleteIfExists(config.progressPath());

        EngineBridge bridge = new EngineBridge(config.pythonExecutable());
        GhidraCaptureService captureService = new GhidraCaptureService(config.decompilerTimeout());
        List<Function> functions = new ArrayList<>();
        FunctionIterator iterator = currentProgram.getFunctionManager().getFunctions(true);
        while (iterator.hasNext()) {
            Function function = iterator.next();
            if (!function.isExternal() && config.functionPattern().matcher(function.getName()).find()) {
                functions.add(function);
            }
        }

        monitor.initialize(functions.size(), "PseudoForge batch analysis");
        int succeeded = 0;
        int failed = 0;
        try {
            for (Function function : functions) {
                monitor.checkCancelled();
                monitor.setMessage("PseudoForge: " + function.getName());
                JsonObject progress = new JsonObject();
                progress.addProperty("function", function.getName());
                progress.addProperty("ea", function.getEntryPoint().toString());
                try {
                    GhidraCaptureService.CaptureBundle capture = captureService.capture(currentProgram,
                        function, null, config.caseValue(), config.helperDepth(),
                        config.caseValue() != null, monitor);
                    Path functionOutput = config.outputDirectory().resolve(
                        Long.toUnsignedString(function.getEntryPoint().getOffset(), 16) + "_" +
                            safeName(function.getName()));
                    JsonObject request = new JsonObject();
                    request.addProperty("command", "analyze");
                    request.add("capture", capture.capture());
                    request.add("helper_captures", capture.helperCaptures());
                    request.add("helper_capture_ledger", capture.helperCaptureLedger());
                    request.add("disasm_slices", capture.disasmSlices());

                    JsonObject options = new JsonObject();
                    options.addProperty("profile_dir", config.profileDirectory());
                    options.addProperty("projection_policy", config.projectionPolicy());
                    options.addProperty("helper_depth", config.helperDepth());
                    options.addProperty("target_path", config.targetPath().toString());
                    options.addProperty("forge_path", config.forgePath().toString());
                    if (config.exportBundles()) {
                        options.addProperty("output_dir", functionOutput.toString());
                    }
                    if (config.caseValue() != null) {
                        JsonArray values = new JsonArray();
                        values.add(Long.toUnsignedString(config.caseValue().longValue()));
                        options.add("case_values", values);
                        options.addProperty("case_report", config.caseReport());
                        options.addProperty("force_deterministic", true);
                    }
                    JsonArray ruleDirs = new JsonArray();
                    config.ruleDirectories().forEach(ruleDirs::add);
                    options.add("rule_dirs", ruleDirs);
                    JsonObject llm = new JsonObject();
                    llm.addProperty("enabled", false);
                    options.add("llm", llm);
                    request.add("options", options);

                    JsonObject response = bridge.invoke(request, monitor);
                    progress.addProperty("status", "complete");
                    progress.addProperty("fingerprint", response.get("fingerprint").getAsString());
                    progress.addProperty("warnings", response.getAsJsonArray("warnings").size());
                    progress.addProperty("artifacts", response.getAsJsonObject("artifacts").size());
                    if (config.caseValue() != null && response.has("case_report")) {
                        Files.createDirectories(functionOutput);
                        Path reportPath = functionOutput.resolve(safeName(function.getName()) + ".focused-" +
                            config.caseReport() + ".md");
                        Files.writeString(reportPath, response.get("case_report").getAsString(),
                            StandardCharsets.UTF_8);
                        progress.addProperty("focused_report", reportPath.toString());
                    }
                    succeeded++;
                }
                catch (Exception error) {
                    progress.addProperty("status", "failed");
                    progress.addProperty("error", error.getMessage());
                    failed++;
                    printerr("PseudoForge failed for " + function.getName() + ": " + error);
                }
                appendProgress(config.progressPath(), progress);
                monitor.incrementProgress(1);
            }
        }
        finally {
            bridge.cancel();
        }
        println("PseudoForge batch complete: " + succeeded + " succeeded, " + failed +
            " failed. Progress: " + config.progressPath());
    }

    private static void appendProgress(Path path, JsonObject record) throws Exception {
        Files.writeString(path, GSON.toJson(record) + "\n", StandardCharsets.UTF_8,
            StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    private static String safeName(String value) {
        String result = value.replaceAll("[^A-Za-z0-9_.-]+", "_");
        return result.isBlank() ? "function" : result;
    }

    private record Config(Path outputDirectory, Path progressPath, Path targetPath, Path forgePath,
            String pythonExecutable, String profileDirectory, List<String> ruleDirectories,
            String projectionPolicy, int helperDepth, int decompilerTimeout, boolean exportBundles,
            Pattern functionPattern, Long caseValue, String caseReport) {

        static Config parse(String[] args, String programName, String executablePath)
                throws Exception {
            Path output = Application.getUserSettingsDirectory().toPath().resolve("pseudoforge")
                    .resolve(safeName(programName)).resolve("batch");
            String python = System.getProperty("os.name", "").toLowerCase(Locale.ROOT)
                    .contains("win") ? "py" : "python3";
            String profile = "";
            List<String> rules = new ArrayList<>();
            String projection = "review_only";
            int helperDepth = 2;
            int timeout = 60;
            boolean export = true;
            Pattern functions = Pattern.compile(".*");
            Long caseValue = null;
            String caseReport = "buffer";
            for (String argument : args) {
                if (argument.startsWith("--output=")) {
                    output = Path.of(argument.substring("--output=".length())).toAbsolutePath();
                }
                else if (argument.startsWith("--python=")) {
                    python = argument.substring("--python=".length());
                }
                else if (argument.startsWith("--profile=")) {
                    profile = argument.substring("--profile=".length());
                }
                else if (argument.startsWith("--rules=")) {
                    rules.add(argument.substring("--rules=".length()));
                }
                else if (argument.startsWith("--projection=")) {
                    projection = argument.substring("--projection=".length());
                }
                else if (argument.startsWith("--helper-depth=")) {
                    helperDepth = Integer.parseInt(
                        argument.substring("--helper-depth=".length()));
                    if (helperDepth < 2 || helperDepth > 4) {
                        throw new IllegalArgumentException("--helper-depth must be 2, 3, or 4");
                    }
                }
                else if (argument.startsWith("--decompiler-timeout=")) {
                    timeout = Math.max(10, Math.min(600,
                        Integer.parseInt(argument.substring("--decompiler-timeout=".length()))));
                }
                else if (argument.startsWith("--function-regex=")) {
                    functions = Pattern.compile(argument.substring("--function-regex=".length()));
                }
                else if (argument.startsWith("--case-value=")) {
                    caseValue = parseInteger(argument.substring("--case-value=".length()));
                }
                else if (argument.startsWith("--case-report=")) {
                    caseReport = argument.substring("--case-report=".length());
                    if (!("buffer".equals(caseReport) || "selector".equals(caseReport))) {
                        throw new IllegalArgumentException("--case-report must be buffer or selector");
                    }
                }
                else if ("--no-export".equals(argument)) {
                    export = false;
                }
                else {
                    throw new IllegalArgumentException("Unknown PseudoForgeBatch argument: " + argument);
                }
            }
            if (!List.of("review_only", "balanced", "aggressive_preview").contains(projection)) {
                throw new IllegalArgumentException(
                    "--projection must be review_only, balanced, or aggressive_preview");
            }
            if (!profile.isBlank() && !Files.isDirectory(Path.of(profile))) {
                throw new IllegalArgumentException("--profile must be an existing directory");
            }
            for (String rule : rules) {
                if (!Files.isDirectory(Path.of(rule))) {
                    throw new IllegalArgumentException(
                        "--rules must name an existing directory: " + rule);
                }
            }
            Files.createDirectories(output);
            String stem = safeName(programName.replaceFirst("\\.[^.]+$", ""));
            Path target = output.resolve(programName);
            if (executablePath != null && !executablePath.isBlank()) {
                target = Path.of(executablePath).toAbsolutePath().normalize();
            }
            return new Config(output, output.resolve("pseudoforge-progress.jsonl"),
                target, output.resolve(stem + ".forge"), python, profile,
                List.copyOf(rules), projection, helperDepth, timeout, export, functions,
                caseValue, caseReport);
        }

        private static long parseInteger(String text) {
            String cleaned = text.trim().replace("'", "");
            while (cleaned.startsWith("(") && cleaned.endsWith(")")) {
                cleaned = cleaned.substring(1, cleaned.length() - 1).trim();
            }
            cleaned = cleaned.replaceFirst("(?i)(ui64|i64|ull|llu|ll|ul|lu|u|l)$", "");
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
                throw new IllegalArgumentException("--case-value is outside the 64-bit range");
            }
            return value.longValue();
        }
    }
}
