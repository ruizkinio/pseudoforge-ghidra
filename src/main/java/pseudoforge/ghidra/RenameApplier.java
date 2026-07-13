package pseudoforge.ghidra;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.google.gson.JsonObject;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Final, identity-backed preflight and Ghidra database rename application. */
public final class RenameApplier {
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");
    private static final Set<String> RESERVED = Set.of(
        "alignas", "alignof", "and", "asm", "auto", "bitand", "bitor", "bool", "break",
        "case", "catch", "char", "class", "compl", "concept", "const", "consteval",
        "constexpr", "constinit", "const_cast", "continue", "co_await", "co_return",
        "co_yield", "decltype", "default", "delete", "do", "double", "dynamic_cast",
        "else", "enum", "explicit", "export", "extern", "false", "float", "for", "friend",
        "goto", "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept",
        "not", "nullptr", "operator", "or", "private", "protected", "public", "register",
        "reinterpret_cast", "requires", "return", "short", "signed", "sizeof", "static",
        "static_assert", "static_cast", "struct", "switch", "template", "this", "thread_local",
        "throw", "true", "try", "typedef", "typeid", "typename", "union", "unsigned", "using",
        "virtual", "void", "volatile", "wchar_t", "while", "xor");

    private RenameApplier() {
    }

    public static ApplyResult apply(Program program, Function function, AnalysisSession session,
            List<JsonObject> selected, GhidraCaptureService captureService, TaskMonitor monitor)
            throws Exception {
        if (!session.matches(program, function.getEntryPoint())) {
            throw new IllegalStateException(
                "Current function no longer matches the analyzed PseudoForge session");
        }
        if (program.getCurrentTransactionInfo() != null) {
            throw new IllegalStateException(
                "PseudoForge rename apply refused while another Ghidra transaction is active");
        }
        monitor.setMessage("Re-decompiling for rename identity preflight");
        GhidraCaptureService.DecompiledCapture current =
            captureService.decompile(program, function, false, monitor);
        HighFunction highFunction = current.highFunction();
        List<HighSymbol> symbols = sortedSymbols(highFunction);
        Map<String, CurrentSymbol> byName = currentSymbols(symbols);
        Set<String> currentNames = new HashSet<>(byName.keySet());
        Set<String> usedTargets = new HashSet<>();
        List<PlannedRename> accepted = new ArrayList<>();
        List<String> rejected = new ArrayList<>();

        for (JsonObject rename : selected) {
            monitor.checkCancelled();
            String oldName = text(rename, "old");
            String newName = text(rename, "new");
            String kind = text(rename, "kind").toLowerCase();
            if (!rename.has("apply") || !rename.get("apply").getAsBoolean()) {
                rejected.add(oldName + "->" + newName + ": candidate is not marked apply-safe");
                continue;
            }
            if (!("arg".equals(kind) || "lvar".equals(kind))) {
                rejected.add(oldName + "->" + newName + ": unsupported rename kind " + kind);
                continue;
            }
            if (!IDENTIFIER.matcher(newName).matches() || RESERVED.contains(newName)) {
                rejected.add(oldName + "->" + newName + ": invalid or reserved C identifier");
                continue;
            }
            CurrentSymbol symbol = byName.get(oldName);
            if (symbol == null) {
                rejected.add(oldName + "->" + newName + ": current local/argument is missing");
                continue;
            }
            if ("arg".equals(kind) != symbol.symbol().isParameter()) {
                rejected.add(oldName + "->" + newName + ": variable kind changed since analysis");
                continue;
            }
            String expectedIdentity = text(rename, "identity");
            if (!expectedIdentity.isBlank() && !expectedIdentity.equals(symbol.identity())) {
                rejected.add(oldName + "->" + newName + ": variable identity changed since analysis");
                continue;
            }
            if (!newName.equals(oldName) && currentNames.contains(newName)) {
                rejected.add(oldName + "->" + newName + ": target collides with a current variable");
                continue;
            }
            if (!usedTargets.add(newName)) {
                rejected.add(oldName + "->" + newName + ": duplicate selected target");
                continue;
            }
            accepted.add(new PlannedRename(symbol, oldName, newName));
        }

        List<String> applied = new ArrayList<>();
        if (!accepted.isEmpty()) {
            int transaction = program.startTransaction("Apply PseudoForge selected renames");
            boolean commit = false;
            try {
                for (PlannedRename rename : accepted) {
                    monitor.checkCancelled();
                    try {
                        HighSymbol symbol = rename.current().symbol();
                        if (symbol.isParameter()) {
                            Parameter parameter = function.getParameter(symbol.getCategoryIndex());
                            if (parameter == null) {
                                throw new IllegalStateException("parameter ordinal is unavailable");
                            }
                            parameter.setName(rename.newName(), SourceType.USER_DEFINED);
                        }
                        else {
                            HighFunctionDBUtil.updateDBVariable(symbol, rename.newName(), null,
                                SourceType.USER_DEFINED);
                        }
                        applied.add(rename.oldName() + "->" + rename.newName());
                    }
                    catch (Exception error) {
                        rejected.add(rename.oldName() + "->" + rename.newName() +
                            ": Ghidra rejected rename: " + error.getMessage());
                    }
                }
                commit = !applied.isEmpty();
            }
            catch (CancelledException cancelled) {
                throw cancelled;
            }
            finally {
                program.endTransaction(transaction, commit);
            }
        }
        return new ApplyResult(List.copyOf(applied), List.copyOf(rejected));
    }

    private static List<HighSymbol> sortedSymbols(HighFunction highFunction) {
        List<HighSymbol> result = new ArrayList<>();
        Iterator<HighSymbol> iterator = highFunction.getLocalSymbolMap().getSymbols();
        iterator.forEachRemaining(result::add);
        result.removeIf(symbol -> symbol == null || symbol.getName() == null || symbol.getName().isBlank());
        result.sort(Comparator
            .comparing((HighSymbol symbol) -> !symbol.isParameter())
            .thenComparingInt(symbol -> symbol.isParameter() ? symbol.getCategoryIndex() : 0)
            .thenComparing(RenameApplier::storage)
            .thenComparing(HighSymbol::getName));
        return result;
    }

    private static Map<String, CurrentSymbol> currentSymbols(List<HighSymbol> symbols) {
        Map<String, CurrentSymbol> result = new LinkedHashMap<>();
        int localIndex = 0;
        for (HighSymbol symbol : symbols) {
            boolean argument = symbol.isParameter();
            int index = argument ? symbol.getCategoryIndex() : localIndex++;
            String type = symbol.getDataType() == null ? "" : symbol.getDataType().getDisplayName();
            String location = storage(symbol);
            String identity = GhidraCaptureService.identity(symbol.getName(), type, argument, index,
                location);
            result.putIfAbsent(symbol.getName(), new CurrentSymbol(symbol, identity));
        }
        return result;
    }

    private static String storage(HighSymbol symbol) {
        try {
            return symbol.getStorage() == null ? "" : symbol.getStorage().toString();
        }
        catch (RuntimeException error) {
            return "";
        }
    }

    private static String text(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : "";
    }

    private record CurrentSymbol(HighSymbol symbol, String identity) {
    }

    private record PlannedRename(CurrentSymbol current, String oldName, String newName) {
    }

    public record ApplyResult(List<String> applied, List<String> rejected) {
    }
}
