package pseudoforge.ghidra;

import static org.junit.Assert.*;

import java.lang.reflect.Proxy;

import org.junit.Test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.listing.Program;

public class AnalysisSessionCacheTest {
    private final AnalysisSessionCache cache = new AnalysisSessionCache();
    private final ProgramState owner = new ProgramState();
    private final Address entry = new GenericAddressSpace("ram", 64, AddressSpace.TYPE_RAM, 0)
            .getAddress(0x401000);

    @Test
    public void freshSessionUsesCapturedState() {
        assertTrue(cache.opened(owner.program));
        var state = cache.snapshot(owner.program);
        AnalysisSession session = session(owner.program, entry);
        cache.put(state, session);

        assertEquals(owner.modification, state.modificationNumber());
        assertSame(session, cache.get(owner.program, entry));
        assertSame(state, cache.stateFor(session));
        assertTrue(cache.isCurrent(session));
        assertFalse(cache.opened(owner.program));
        assertSame(session, cache.get(owner.program, entry));
    }

    @Test
    public void equalProgramsDoNotShareIdentityOrLifetime() {
        ProgramState other = new ProgramState();
        assertEquals(owner.program, other.program);
        cache.opened(owner.program);
        cache.opened(other.program);
        AnalysisSession first = session(owner.program, entry);
        AnalysisSession second = session(other.program, entry);
        cache.put(cache.snapshot(owner.program), first);
        cache.put(cache.snapshot(other.program), second);

        assertSame(first, cache.get(owner.program, entry));
        assertSame(second, cache.get(other.program, entry));
        assertFalse(first.matches(other.program, entry));
        cache.closed(owner.program);
        assertNull(cache.get(owner.program, entry));
        assertSame(second, cache.get(other.program, entry));
    }

    @Test
    public void addressesKeepTheirSpacesEvenAtTheSameOffset() {
        Address overlayEntry = new GenericAddressSpace("overlay", 64, AddressSpace.TYPE_RAM, 1)
                .getAddress(entry.getOffset());
        assertEquals(entry.getOffset(), overlayEntry.getOffset());
        assertNotEquals(entry, overlayEntry);
        cache.opened(owner.program);
        var state = cache.snapshot(owner.program);
        AnalysisSession ram = session(owner.program, entry);
        AnalysisSession overlay = session(owner.program, overlayEntry);
        cache.put(state, ram);
        cache.put(state, overlay);

        assertSame(ram, cache.get(owner.program, entry));
        assertSame(overlay, cache.get(owner.program, overlayEntry));
    }

    @Test
    public void modificationInvalidatesLookupAndPreviouslyQueuedDisplay() {
        AnalysisSession session = cacheSession();
        owner.modification++;

        assertNull(cache.get(owner.program, entry));
        assertFalse(cache.isCurrent(session));
        assertNull(cache.stateFor(session));
    }

    @Test
    public void modificationDuringCaptureOrWorkerRejectsLateInsertion() {
        cache.opened(owner.program);
        var beforeCapture = cache.snapshot(owner.program);
        owner.modification++;

        assertThrows(IllegalStateException.class, () -> cache.requireCurrent(beforeCapture));
        assertThrows(IllegalStateException.class,
            () -> cache.put(beforeCapture, session(owner.program, entry)));
        assertNull(cache.get(owner.program, entry));
    }

    @Test
    public void undoAndRedoNumbersDoNotReviveOldResults() {
        AnalysisSession session = cacheSession();
        owner.modification += 3; // Edit, undo, redo all advance Ghidra's modification number.

        assertFalse(cache.isCurrent(session));
        assertNull(cache.get(owner.program, entry));
    }

    @Test
    public void closeAndReopenRejectsLateWorkerAndQueuedDisplayEvenIfAnotherConsumerKeepsProgramAlive() {
        AnalysisSession session = cacheSession();
        var oldLifetime = cache.snapshot(owner.program);
        cache.closed(owner.program);
        assertFalse(owner.closed);
        assertFalse(cache.isCurrent(session));
        assertFalse(cache.isOpen(oldLifetime));
        assertThrows(IllegalStateException.class, () -> cache.snapshot(owner.program));
        cache.opened(owner.program);

        assertFalse(cache.isCurrent(session));
        assertThrows(IllegalStateException.class, () -> cache.put(oldLifetime, session));
        assertNull(cache.get(owner.program, entry));
        assertTrue(cache.isCurrent(cache.snapshot(owner.program)));
    }

    @Test
    public void closedDomainObjectIsRejectedBeforeCloseEvent() {
        AnalysisSession session = cacheSession();
        var state = cache.snapshot(owner.program);
        owner.closed = true;

        assertNull(cache.get(owner.program, entry));
        assertFalse(cache.isCurrent(session));
        assertThrows(IllegalStateException.class, () -> cache.snapshot(owner.program));
        assertThrows(IllegalStateException.class, () -> cache.put(state, session));
    }

    @Test
    public void disposalClearsCacheAndRejectsLateWorkOrReopening() {
        AnalysisSession session = cacheSession();
        var state = cache.snapshot(owner.program);
        cache.dispose();

        assertFalse(cache.opened(owner.program));
        assertTrue(cache.openPrograms().isEmpty());
        assertFalse(cache.isCurrent(session));
        assertFalse(cache.isOpen(state));
        assertNull(cache.get(owner.program, entry));
        assertThrows(IllegalStateException.class, () -> cache.put(state, session));
        assertThrows(IllegalStateException.class, () -> cache.snapshot(owner.program));
    }

    @Test
    public void replacementDoesNotAllowAnOldCallbackToShowOrRemoveNewResult() {
        AnalysisSession old = cacheSession();
        AnalysisSession replacement = session(owner.program, entry);
        cache.put(cache.snapshot(owner.program), replacement);
        cache.remove(old);

        assertFalse(cache.isCurrent(old));
        assertSame(replacement, cache.get(owner.program, entry));
    }

    @Test
    public void nullAndUnopenedLookupsMissWithoutOpeningPrograms() {
        assertNull(cache.get(null, entry));
        assertNull(cache.get(owner.program, null));
        assertFalse(cache.opened(null));
        assertThrows(IllegalStateException.class, () -> cache.snapshot(owner.program));
        assertThrows(IllegalStateException.class, () -> cache.snapshot(null));
        assertTrue(cache.openPrograms().isEmpty());
    }

    @Test
    public void cannotAttachAnotherProgramsSessionToCapture() {
        cache.opened(owner.program);
        var state = cache.snapshot(owner.program);
        AnalysisSession other = session(new ProgramState().program, entry);
        assertThrows(IllegalArgumentException.class, () -> cache.put(state, other));
    }

    @Test
    public void sessionDropsOnlyAggregateTextAndOwnsItsPerFunctionJson() {
        JsonObject response = JsonParser.parseString("""
            {"ok":true,"command":"analyze","function":"f","ea":4198400,
             "plan":{"renames":[]},"prototype_proposal":{"blockers":[]},
             "warnings":[],"llm_status":"forced_deterministic","forge_path":"sample.forge",
             "artifacts":{"forge":"sample.forge"},"forge_text":"entire program aggregate"}
            """).getAsJsonObject();
        JsonObject expected = response.deepCopy();
        expected.remove("forge_text");
        AnalysisSession session = new AnalysisSession(owner.program, entry, "f", "fingerprint",
            "raw", "cleaned", "summary", "sample.forge", response);

        assertEquals(expected, session.result());
        assertTrue(response.has("forge_text"));
        response.getAsJsonObject("plan").addProperty("changed", true);
        response.addProperty("forge_text", "later aggregate");
        assertEquals(expected, session.result());
        assertEquals(expected, JsonParser.parseString(session.result().toString()));
    }

    private AnalysisSession cacheSession() {
        cache.opened(owner.program);
        AnalysisSession session = session(owner.program, entry);
        cache.put(cache.snapshot(owner.program), session);
        return session;
    }

    private static AnalysisSession session(Program program, Address entry) {
        return new AnalysisSession(program, entry, "f", "fingerprint", "raw", "cleaned",
            "summary", "sample.forge", new JsonObject());
    }

    private static final class ProgramState {
        long modification = 17;
        boolean closed;
        final Program program = (Program) Proxy.newProxyInstance(Program.class.getClassLoader(),
            new Class<?>[] { Program.class }, (proxy, method, arguments) -> switch (method.getName()) {
                case "getModificationNumber" -> modification;
                case "isClosed" -> closed;
                case "equals" -> arguments[0] instanceof Program;
                case "hashCode" -> 1;
                case "toString" -> "test-program";
                default -> throw new AssertionError("Unexpected program access: " + method.getName());
            });
    }
}
