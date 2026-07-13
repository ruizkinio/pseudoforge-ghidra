package pseudoforge.ghidra;

import com.google.gson.JsonObject;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;

/** Immutable cached analysis result tied to one Ghidra program/function. */
public record AnalysisSession(Program program, Address entryPoint, String functionName,
        String fingerprint, String rawText, String cleanedText, String summary,
        String forgePath, JsonObject result) {

    public boolean matches(Program candidateProgram, Address candidateEntry) {
        return program == candidateProgram && entryPoint != null && entryPoint.equals(candidateEntry);
    }
}
