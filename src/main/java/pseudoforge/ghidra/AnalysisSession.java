package pseudoforge.ghidra;

import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;

/** Immutable cached analysis result tied to one Ghidra program/function. */
public record AnalysisSession(Program program, Address entryPoint, String functionName,
        String fingerprint, String rawText, String cleanedText, String summary,
        String forgePath, JsonObject result) {

    public AnalysisSession {
        // The worker's aggregate can contain every function. Retain only per-function data.
        JsonObject perFunction = new JsonObject();
        for (var member : result.entrySet()) {
            if (!"forge_text".equals(member.getKey())) {
                perFunction.add(member.getKey(), member.getValue().deepCopy());
            }
        }
        result = perFunction;
    }

    public boolean matches(Program candidateProgram, Address candidateEntry) {
        return program == candidateProgram && entryPoint != null && entryPoint.equals(candidateEntry);
    }
}
