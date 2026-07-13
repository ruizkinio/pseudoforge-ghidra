package pseudoforge.ghidra;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Queue;
import java.util.Set;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Captures Ghidra decompiler, High P-code, symbol, and listing evidence. */
public final class GhidraCaptureService {
    private static final int MAX_HELPERS = 64;
    private static final int MAX_IMPORTS = 5000;
    private static final int MAX_EXPORTS = 2000;
    private static final int MAX_PCODE_OPS = 8192;
    private static final int MAX_CONSTANTS = 512;
    private static final int MAX_DISASM_INSTRUCTIONS = 512;

    private final int timeoutSeconds;

    public GhidraCaptureService(int timeoutSeconds) {
        this.timeoutSeconds = Math.max(10, Math.min(600, timeoutSeconds));
    }

    public CaptureBundle capture(Program program, Function function, Address focusedEntry,
            Long commandValue, int helperDepth, boolean focused, TaskMonitor monitor)
            throws Exception {
        monitor.setMessage("Decompiling " + function.getName());
        DecompiledCapture primary = decompile(program, function, true, monitor);
        HelperCaptureBundle helpers =
            captureHelpers(program, primary, helperDepth, focused, monitor);
        JsonArray slices = new JsonArray();
        if (commandValue != null) {
            JsonObject slice = captureDisassemblySlice(program, function, focusedEntry,
                commandValue.longValue(), monitor);
            if (slice != null) {
                slices.add(slice);
            }
        }
        return new CaptureBundle(primary.payload(), helpers.captures(), helpers.ledger(), slices,
            primary.pseudocode(), primary.highFunction());
    }

    public DecompiledCapture decompile(Program program, Function function, boolean fullContext,
            TaskMonitor monitor) throws Exception {
        DecompileOptions options = new DecompileOptions();
        DecompInterface decompiler = new DecompInterface();
        try {
            decompiler.setOptions(options);
            if (!decompiler.openProgram(program)) {
                throw new IllegalStateException("Could not initialize Ghidra decompiler: " +
                    decompiler.getLastMessage());
            }
            DecompileResults results = decompiler.decompileFunction(function, timeoutSeconds, monitor);
            if (!results.decompileCompleted() || results.getDecompiledFunction() == null ||
                results.getHighFunction() == null) {
                throw new IllegalStateException("Ghidra decompilation failed for " + function.getName() +
                    ": " + results.getErrorMessage());
            }
            HighFunction highFunction = results.getHighFunction();
            String pseudocode = results.getDecompiledFunction().getC();
            JsonObject payload = capturePayload(program, function, highFunction, pseudocode, fullContext);
            Set<Function> callees = directCallees(program, highFunction);
            return new DecompiledCapture(payload, pseudocode, highFunction, callees);
        }
        finally {
            decompiler.dispose();
        }
    }

    private HelperCaptureBundle captureHelpers(Program program, DecompiledCapture primary, int maxDepth,
            boolean focused, TaskMonitor monitor) throws Exception {
        JsonArray result = new JsonArray();
        JsonArray ledger = new JsonArray();
        int depthLimit = focused ? Math.max(2, Math.min(4, maxDepth)) : 1;
        int limit = focused ? helperLimit(depthLimit) : 8;
        if (depthLimit == 0) {
            return new HelperCaptureBundle(result, ledger);
        }

        record Pending(Function function, String requestedName, int depth) {
        }
        Queue<Pending> queue = new ArrayDeque<>();
        primary.callees().stream()
                .sorted(Comparator.comparing(Function::getName))
                .forEach(function -> queue.add(new Pending(function, function.getName(), 1)));
        Set<Address> seen = new HashSet<>();
        while (!queue.isEmpty() && result.size() < limit) {
            monitor.checkCancelled();
            Pending pending = queue.remove();
            Function function = normalizeThunk(pending.function());
            if (function == null || !seen.add(function.getEntryPoint())) {
                continue;
            }
            JsonObject status = helperStatus(pending.requestedName(), pending.depth());
            if (function.isExternal()) {
                status.addProperty("status", "capture_unavailable");
                status.addProperty("reason", "Ghidra resolved an external function without a body");
                ledger.add(status);
                continue;
            }
            monitor.setMessage("Capturing helper " + function.getName() + " (depth " +
                pending.depth() + ")");
            try {
                DecompiledCapture helper = decompile(program, function, false, monitor);
                JsonObject helperPayload = helper.payload();
                helperPayload.addProperty("_requested_name", pending.requestedName());
                result.add(helperPayload);
                status.addProperty("status", "captured");
                status.addProperty("reason", "captured by the Ghidra decompiler");
                status.addProperty("ea", "0x" +
                    Long.toUnsignedString(function.getEntryPoint().getOffset(), 16).toUpperCase());
                status.addProperty("captured_name", function.getName());
                status.addProperty("call_count", helper.callees().size());
                ledger.add(status);
                if (pending.depth() < depthLimit) {
                    helper.callees().stream()
                            .sorted(Comparator.comparing(Function::getName))
                            .forEach(callee -> queue.add(new Pending(callee, callee.getName(),
                                pending.depth() + 1)));
                }
            }
            catch (CancelledException cancelled) {
                throw cancelled;
            }
            catch (Exception ignored) {
                status.addProperty("status", "capture_failed");
                status.addProperty("reason", ignored.getMessage() == null
                        ? ignored.getClass().getSimpleName() : ignored.getMessage());
                ledger.add(status);
            }
        }
        while (!queue.isEmpty()) {
            Pending pending = queue.remove();
            Function function = normalizeThunk(pending.function());
            if (function == null || !seen.add(function.getEntryPoint())) {
                continue;
            }
            JsonObject status = helperStatus(pending.requestedName(), pending.depth());
            status.addProperty("status", "capture_limit_skipped");
            status.addProperty("reason",
                "helper capture limit reached before this candidate was attempted");
            ledger.add(status);
        }
        return new HelperCaptureBundle(result, ledger);
    }

    private static int helperLimit(int depth) {
        return switch (depth) {
            case 2 -> 12;
            case 3 -> 32;
            default -> MAX_HELPERS;
        };
    }

    private static JsonObject helperStatus(String name, int depth) {
        JsonObject result = new JsonObject();
        result.addProperty("name", name == null ? "" : name);
        result.addProperty("depth", depth);
        return result;
    }

    private static Function normalizeThunk(Function function) {
        if (function == null) {
            return null;
        }
        Function target = function.getThunkedFunction(true);
        return target == null ? function : target;
    }

    private JsonObject capturePayload(Program program, Function function, HighFunction highFunction,
            String pseudocode, boolean fullContext) {
        JsonObject capture = new JsonObject();
        capture.addProperty("name", function.getName());
        capture.addProperty("ea", unsigned(function.getEntryPoint()));
        capture.addProperty("prototype", function.getPrototypeString(false, true));
        capture.addProperty("pseudocode", pseudocode);
        capture.addProperty("source_path", executablePath(program));

        List<HighSymbol> symbols = sortedSymbols(highFunction);
        capture.add("lvars", localVariables(symbols));
        JsonObject ir = irEvidence(program, highFunction, symbols);
        capture.add("ir_evidence", ir);
        capture.add("calls", callNames(program, highFunction));
        capture.add("profile_context", profileContext(program, fullContext));
        return capture;
    }

    private static List<HighSymbol> sortedSymbols(HighFunction highFunction) {
        List<HighSymbol> result = new ArrayList<>();
        Iterator<HighSymbol> iterator = highFunction.getLocalSymbolMap().getSymbols();
        iterator.forEachRemaining(result::add);
        result.removeIf(symbol -> symbol == null || symbol.getName() == null ||
            symbol.getName().isBlank());
        result.sort(Comparator
                .comparing((HighSymbol symbol) -> !symbol.isParameter())
                .thenComparingInt(symbol -> symbol.isParameter() ? symbol.getCategoryIndex() : 0)
                .thenComparing(symbol -> safeStorage(symbol))
                .thenComparing(HighSymbol::getName));
        return result;
    }

    private static JsonArray localVariables(List<HighSymbol> symbols) {
        JsonArray result = new JsonArray();
        int localIndex = 0;
        for (HighSymbol symbol : symbols) {
            boolean argument = symbol.isParameter();
            int index = argument ? symbol.getCategoryIndex() : localIndex++;
            String type = symbol.getDataType() == null ? "" : symbol.getDataType().getDisplayName();
            String location = safeStorage(symbol);
            JsonObject item = new JsonObject();
            item.addProperty("name", symbol.getName());
            item.addProperty("type", type);
            item.addProperty("is_arg", argument);
            item.addProperty("index", index);
            item.addProperty("location", location);
            item.addProperty("name_locked", symbol.isNameLocked());
            item.addProperty("identity", identity(symbol.getName(), type, argument, index, location));
            result.add(item);
        }
        return result;
    }

    private static String safeStorage(HighSymbol symbol) {
        try {
            return symbol.getStorage() == null ? "" : symbol.getStorage().toString();
        }
        catch (RuntimeException error) {
            return "";
        }
    }

    public static String identity(String name, String type, boolean argument, int index,
            String location) {
        String payload = String.join("\u001f", name == null ? "" : name,
            type == null ? "" : type, argument ? "arg" : "local", Integer.toString(index),
            location == null ? "" : location);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(payload.getBytes(StandardCharsets.UTF_8));
            StringBuilder result = new StringBuilder(digest.length * 2);
            for (byte value : digest) {
                result.append(String.format("%02x", value & 0xff));
            }
            return result.toString();
        }
        catch (NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static JsonObject irEvidence(Program program, HighFunction highFunction,
            List<HighSymbol> symbols) {
        JsonObject result = new JsonObject();
        result.addProperty("schema", "pseudoforge_ir_evidence_v1");
        result.addProperty("adapter", "ghidra_high_pcode_v1");
        result.addProperty("source", "ghidra_high_pcode");

        JsonArray types = new JsonArray();
        JsonArray chains = new JsonArray();
        for (HighSymbol symbol : symbols) {
            String typeName = symbol.getDataType() == null ? "" : symbol.getDataType().getDisplayName();
            JsonObject type = new JsonObject();
            type.addProperty("name", symbol.getName());
            type.addProperty("type_text", typeName);
            type.addProperty("source", symbol.isParameter() ? "ghidra_high_parameter"
                    : "ghidra_high_local");
            type.addProperty("confidence", 0.95);
            type.addProperty("evidence", "Ghidra HighSymbol and DataType");
            types.add(type);

            JsonObject chain = useDefChain(symbol);
            if (chain != null) {
                chains.add(chain);
            }
        }

        JsonArray callSites = new JsonArray();
        JsonArray constants = new JsonArray();
        Set<String> seenConstants = new HashSet<>();
        Iterator<PcodeOpAST> operations = highFunction.getPcodeOps();
        int opCount = 0;
        while (operations.hasNext() && opCount++ < MAX_PCODE_OPS) {
            PcodeOpAST operation = operations.next();
            if (operation.getOpcode() == PcodeOp.CALL || operation.getOpcode() == PcodeOp.CALLIND) {
                callSites.add(callSite(program, operation));
            }
            for (Varnode input : operation.getInputs()) {
                if (input == null || !input.isConstant() || constants.size() >= MAX_CONSTANTS) {
                    continue;
                }
                String key = Long.toUnsignedString(input.getOffset()) + ":" + operation.getMnemonic();
                if (!seenConstants.add(key)) {
                    continue;
                }
                JsonObject origin = new JsonObject();
                origin.addProperty("value", "0x" + Long.toUnsignedString(input.getOffset(), 16));
                origin.addProperty("origin", "ghidra_high_pcode_constant");
                origin.addProperty("expression", operation.toString());
                origin.addProperty("confidence", 0.95);
                origin.addProperty("evidence", operation.getSeqnum().toString());
                constants.add(origin);
            }
        }

        JsonArray diagnostics = new JsonArray();
        diagnostics.add("ghidra_high_pcode:present");
        diagnostics.add("ghidra_high_pcode:lvars:" + symbols.size());
        diagnostics.add("ghidra_high_pcode:call_sites:" + callSites.size());
        diagnostics.add("ghidra_high_pcode:use_def:" + chains.size());
        result.addProperty("available", !symbols.isEmpty() || !callSites.isEmpty());
        result.add("use_def_chains", chains);
        result.add("value_ranges", new JsonArray());
        result.add("local_type_snapshots", types);
        result.add("constant_origins", constants);
        result.add("call_site_signatures", callSites);
        result.add("diagnostics", diagnostics);
        return result;
    }

    private static JsonObject useDefChain(HighSymbol symbol) {
        HighVariable variable = symbol.getHighVariable();
        if (variable == null) {
            return null;
        }
        LinkedHashSet<String> definitions = new LinkedHashSet<>();
        LinkedHashSet<String> uses = new LinkedHashSet<>();
        for (Varnode instance : variable.getInstances()) {
            if (instance.getDef() != null && definitions.size() < 32) {
                definitions.add(instance.getDef().toString());
            }
            Iterator<PcodeOp> descendants = instance.getDescendants();
            while (descendants.hasNext() && uses.size() < 64) {
                uses.add(descendants.next().toString());
            }
        }
        if (definitions.isEmpty() && uses.isEmpty()) {
            return null;
        }
        JsonObject result = new JsonObject();
        result.addProperty("variable", symbol.getName());
        result.add("definitions", strings(definitions));
        result.add("uses", strings(uses));
        result.addProperty("confidence", 0.92);
        result.addProperty("evidence", "Ghidra HighVariable SSA instances");
        return result;
    }

    private static JsonObject callSite(Program program, PcodeOp operation) {
        JsonObject result = new JsonObject();
        result.addProperty("call_name", callName(program, operation));
        Varnode output = operation.getOutput();
        result.addProperty("return_type", highType(output));
        JsonArray argumentTypes = new JsonArray();
        JsonArray argumentNames = new JsonArray();
        for (int index = 1; index < operation.getNumInputs(); index++) {
            Varnode input = operation.getInput(index);
            argumentTypes.add(highType(input));
            argumentNames.add(highName(input));
        }
        result.add("argument_types", argumentTypes);
        result.add("argument_names", argumentNames);
        result.addProperty("confidence", 0.92);
        result.addProperty("evidence", "Ghidra High P-code " + operation.getSeqnum());
        return result;
    }

    private static String highType(Varnode node) {
        HighVariable high = node == null ? null : node.getHigh();
        return high == null || high.getDataType() == null ? "" :
            high.getDataType().getDisplayName();
    }

    private static String highName(Varnode node) {
        HighVariable high = node == null ? null : node.getHigh();
        if (high != null && high.getName() != null) {
            return high.getName();
        }
        return node == null ? "" : node.toString();
    }

    private static JsonArray callNames(Program program, HighFunction highFunction) {
        LinkedHashSet<String> names = new LinkedHashSet<>();
        Iterator<PcodeOpAST> operations = highFunction.getPcodeOps();
        int count = 0;
        while (operations.hasNext() && count++ < MAX_PCODE_OPS) {
            PcodeOpAST operation = operations.next();
            if (operation.getOpcode() != PcodeOp.CALL && operation.getOpcode() != PcodeOp.CALLIND) {
                continue;
            }
            String name = callName(program, operation);
            if (!name.isBlank() && !"indirect_call".equals(name)) {
                names.add(name);
            }
        }
        return strings(names);
    }

    private static Set<Function> directCallees(Program program, HighFunction highFunction) {
        Set<Function> result = new LinkedHashSet<>();
        Iterator<PcodeOpAST> operations = highFunction.getPcodeOps();
        int count = 0;
        while (operations.hasNext() && count++ < MAX_PCODE_OPS) {
            PcodeOpAST operation = operations.next();
            if (operation.getOpcode() != PcodeOp.CALL || operation.getNumInputs() == 0) {
                continue;
            }
            Function function = functionForCall(program, operation.getInput(0));
            if (function != null && !function.isExternal()) {
                result.add(function);
            }
        }
        return result;
    }

    private static String callName(Program program, PcodeOp operation) {
        if (operation.getOpcode() == PcodeOp.CALLIND || operation.getNumInputs() == 0) {
            return "indirect_call";
        }
        Varnode target = operation.getInput(0);
        Function function = functionForCall(program, target);
        if (function != null) {
            return function.getName();
        }
        Address address = target.getAddress();
        Symbol symbol = address == null ? null : program.getSymbolTable().getPrimarySymbol(address);
        return symbol == null ? "sub_" + Long.toUnsignedString(target.getOffset(), 16)
                : symbol.getName();
    }

    private static Function functionForCall(Program program, Varnode target) {
        if (target == null || target.getAddress() == null) {
            return null;
        }
        Function function = program.getFunctionManager().getFunctionAt(target.getAddress());
        if (function == null) {
            function = program.getFunctionManager().getReferencedFunction(target.getAddress());
        }
        return function;
    }

    private static JsonObject profileContext(Program program, boolean fullContext) {
        JsonObject result = new JsonObject();
        String executable = executablePath(program);
        String format = normalizeFormat(program.getExecutableFormat());
        String platform = platform(format, executable);
        int bitness = program.getDefaultPointerSize() * 8;
        String processor = program.getLanguage().getProcessor().toString().toLowerCase(Locale.ROOT);
        String architecture = normalizeArchitecture(processor, bitness);
        String compilerSpec = program.getCompilerSpec().getCompilerSpecID().getIdAsString();

        result.addProperty("source_path", executable);
        result.addProperty("image", program.getName());
        result.addProperty("format", format);
        result.addProperty("platform", platform);
        result.addProperty("arch", architecture);
        result.addProperty("architecture", architecture);
        result.addProperty("bitness", bitness);
        result.addProperty("endianness", program.getMemory().isBigEndian() ? "big" : "little");
        result.addProperty("compiler_family", compilerFamily(compilerSpec));
        result.addProperty("abi", compilerSpec);
        result.addProperty("language_runtime", "native");
        result.addProperty("symbol_state", symbolState(program));
        result.addProperty("privilege_domain",
            executable.toLowerCase(Locale.ROOT).endsWith(".sys") ? "kernel" : "user");
        result.addProperty("decompiler", "ghidra");
        result.addProperty("enable_textual_ir_evidence", true);
        if (fullContext) {
            result.add("imports", imports(program));
            result.add("exports", exports(program));
            JsonArray sections = new JsonArray();
            for (MemoryBlock block : program.getMemory().getBlocks()) {
                sections.add(block.getName());
            }
            result.add("sections", sections);
        }
        return result;
    }

    /** Program-level targeting evidence used by the settings/source-context report. */
    public static JsonObject captureProgramContext(Program program) {
        return profileContext(program, true);
    }

    private static JsonArray imports(Program program) {
        JsonArray result = new JsonArray();
        SymbolIterator iterator = program.getSymbolTable().getExternalSymbols();
        int count = 0;
        while (iterator.hasNext() && count++ < MAX_IMPORTS) {
            result.add(iterator.next().getName());
        }
        return result;
    }

    private static JsonArray exports(Program program) {
        JsonArray result = new JsonArray();
        Iterator<Address> iterator = program.getSymbolTable().getExternalEntryPointIterator();
        int count = 0;
        while (iterator.hasNext() && count++ < MAX_EXPORTS) {
            Address address = iterator.next();
            Symbol symbol = program.getSymbolTable().getPrimarySymbol(address);
            if (symbol != null) {
                result.add(symbol.getName());
            }
        }
        return result;
    }

    private static String symbolState(Program program) {
        int total = 0;
        int named = 0;
        FunctionIterator functions = program.getFunctionManager().getFunctions(true);
        while (functions.hasNext() && total < 5000) {
            Function function = functions.next();
            total++;
            if (function.getSymbol().getSource() != SourceType.DEFAULT) {
                named++;
            }
        }
        if (named == 0) {
            return "stripped";
        }
        return named * 4 >= Math.max(1, total) ? "symbols" : "partial";
    }

    private static String executablePath(Program program) {
        String path = program.getExecutablePath();
        return path == null || path.isBlank() ? program.getName() : path;
    }

    private static String normalizeFormat(String value) {
        String lower = value == null ? "" : value.toLowerCase(Locale.ROOT);
        if (lower.contains("portable executable") || lower.matches(".*\\bpe\\b.*")) {
            return "pe";
        }
        if (lower.contains("elf")) {
            return "elf";
        }
        if (lower.contains("mach")) {
            return "macho";
        }
        return lower.isBlank() ? "unknown" : lower;
    }

    private static String platform(String format, String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        if ("pe".equals(format) || lower.endsWith(".exe") || lower.endsWith(".dll") ||
            lower.endsWith(".sys")) {
            return "windows";
        }
        if ("elf".equals(format)) {
            return "linux";
        }
        if ("macho".equals(format)) {
            return "macos";
        }
        return "unknown";
    }

    private static String normalizeArchitecture(String processor, int bitness) {
        if (processor.contains("x86")) {
            return bitness == 64 ? "x86_64" : "x86";
        }
        if (processor.contains("aarch64") || (processor.contains("arm") && bitness == 64)) {
            return "arm64";
        }
        if (processor.contains("arm")) {
            return "arm";
        }
        return processor.isBlank() ? "unknown" : processor;
    }

    private static String compilerFamily(String compilerSpec) {
        String lower = compilerSpec.toLowerCase(Locale.ROOT);
        if (lower.contains("windows") || lower.contains("visual")) {
            return "msvc";
        }
        if (lower.contains("clang")) {
            return "clang";
        }
        if (lower.contains("gcc") || lower.contains("gnu")) {
            return "gcc";
        }
        return compilerSpec;
    }

    public static JsonObject captureDisassemblySlice(Program program, Function function,
            Address requestedEntry, long commandValue, TaskMonitor monitor) throws CancelledException {
        Address entry = requestedEntry;
        if (entry == null || !function.getBody().contains(entry)) {
            entry = findCaseEntry(program, function, commandValue);
        }
        if (entry == null) {
            entry = function.getEntryPoint();
        }

        JsonArray instructions = new JsonArray();
        Queue<Address> queue = new ArrayDeque<>();
        Set<Address> visited = new HashSet<>();
        queue.add(entry);
        while (!queue.isEmpty() && instructions.size() < MAX_DISASM_INSTRUCTIONS) {
            monitor.checkCancelled();
            Address address = queue.remove();
            while (address != null && function.getBody().contains(address) &&
                instructions.size() < MAX_DISASM_INSTRUCTIONS && visited.add(address)) {
                Instruction instruction = program.getListing().getInstructionAt(address);
                if (instruction == null) {
                    instruction = program.getListing().getInstructionAfter(address);
                    if (instruction == null || !function.getBody().contains(instruction.getAddress())) {
                        break;
                    }
                    address = instruction.getAddress();
                    if (!visited.add(address)) {
                        break;
                    }
                }
                instructions.add(disassemblyInstruction(program, instruction));
                for (Address flow : instruction.getFlows()) {
                    if (function.getBody().contains(flow) && !visited.contains(flow)) {
                        queue.add(flow);
                    }
                }
                Address fallThrough = instruction.getFallThrough();
                if (fallThrough == null || instruction.getFlowType().isTerminal()) {
                    break;
                }
                address = fallThrough;
            }
        }

        JsonObject slice = new JsonObject();
        slice.addProperty("command_value", Long.toUnsignedString(commandValue));
        slice.addProperty("function_ea", unsigned(function.getEntryPoint()));
        slice.addProperty("function_name", function.getName());
        slice.addProperty("entry_ea", unsigned(entry));
        slice.add("instructions", instructions);
        slice.add("warnings", new JsonArray());
        slice.addProperty("evidence", "Ghidra listing flow slice from " + entry);
        return slice;
    }

    private static Address findCaseEntry(Program program, Function function, long commandValue) {
        InstructionIterator iterator = program.getListing().getInstructions(function.getBody(), true);
        int remaining = 0;
        while (iterator.hasNext()) {
            Instruction instruction = iterator.next();
            boolean match = false;
            for (int index = 0; index < instruction.getNumOperands(); index++) {
                Scalar scalar = instruction.getScalar(index);
                if (scalar != null && scalar.getUnsignedValue() == commandValue) {
                    match = true;
                    remaining = 4;
                    break;
                }
            }
            if (!match && remaining > 0) {
                remaining--;
            }
            if ((match || remaining > 0) && instruction.getFlowType().isConditional()) {
                Address[] flows = instruction.getFlows();
                if (flows.length > 0 && function.getBody().contains(flows[0])) {
                    return flows[0];
                }
            }
        }
        return null;
    }

    private static JsonObject disassemblyInstruction(Program program, Instruction instruction) {
        JsonObject result = new JsonObject();
        result.addProperty("ea", unsigned(instruction.getAddress()));
        result.addProperty("mnemonic", instruction.getMnemonicString());
        JsonArray operands = new JsonArray();
        for (int index = 0; index < instruction.getNumOperands(); index++) {
            operands.add(instruction.getDefaultOperandRepresentation(index));
        }
        result.add("operands", operands);
        result.addProperty("text", instruction.toString());
        JsonArray successors = new JsonArray();
        for (Address flow : instruction.getFlows()) {
            successors.add(unsigned(flow));
        }
        Address fallThrough = instruction.getFallThrough();
        if (fallThrough != null) {
            successors.add(unsigned(fallThrough));
        }
        result.add("successors", successors);
        result.addProperty("call_target", instruction.getFlowType().isCall()
                ? targetName(program, instruction.getFlows()) : "");
        result.addProperty("branch_taken_reject", targetLooksReject(program, instruction.getFlows()));
        result.addProperty("is_terminal", instruction.getFlowType().isTerminal());
        return result;
    }

    private static String targetName(Program program, Address[] flows) {
        if (flows.length == 0) {
            return "";
        }
        Function function = program.getFunctionManager().getFunctionAt(flows[0]);
        if (function != null) {
            return function.getName();
        }
        Symbol symbol = program.getSymbolTable().getPrimarySymbol(flows[0]);
        return symbol == null ? "" : symbol.getName();
    }

    private static boolean targetLooksReject(Program program, Address[] flows) {
        for (Address flow : flows) {
            Symbol symbol = program.getSymbolTable().getPrimarySymbol(flow);
            String name = symbol == null ? "" : symbol.getName().toLowerCase(Locale.ROOT);
            if (name.contains("reject") || name.contains("fail") || name.contains("error") ||
                name.contains("invalid") || name.contains("mismatch")) {
                return true;
            }
        }
        return false;
    }

    private static JsonArray strings(Iterable<String> values) {
        JsonArray result = new JsonArray();
        for (String value : values) {
            result.add(value);
        }
        return result;
    }

    private static String unsigned(Address address) {
        return address == null ? "0" : Long.toUnsignedString(address.getOffset());
    }

    public record CaptureBundle(JsonObject capture, JsonArray helperCaptures,
            JsonArray helperCaptureLedger, JsonArray disasmSlices, String rawText,
            HighFunction highFunction) {
    }

    private record HelperCaptureBundle(JsonArray captures, JsonArray ledger) {
    }

    public record DecompiledCapture(JsonObject payload, String pseudocode,
            HighFunction highFunction, Set<Function> callees) {
    }
}
