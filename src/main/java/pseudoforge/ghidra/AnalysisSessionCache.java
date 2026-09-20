package pseudoforge.ghidra;

import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;

/** Tool-local cache. A close/reopen creates a new lifetime, even for the same Program object. */
final class AnalysisSessionCache {
    private final Map<Program, ProgramSessions> programs = new IdentityHashMap<>();
    private boolean disposed;

    synchronized boolean opened(Program program) {
        if (disposed || program == null || program.isClosed() || programs.containsKey(program)) {
            return false;
        }
        programs.put(program, new ProgramSessions());
        return true;
    }

    synchronized void closed(Program program) {
        ProgramSessions lifetime = programs.remove(program);
        if (lifetime != null) {
            lifetime.entries.clear();
        }
    }

    synchronized List<Program> openPrograms() {
        return List.copyOf(programs.keySet());
    }

    synchronized void dispose() {
        disposed = true;
        programs.values().forEach(lifetime -> lifetime.entries.clear());
        programs.clear();
    }

    synchronized CaptureState snapshot(Program program) {
        ProgramSessions lifetime = programs.get(program);
        if (disposed || lifetime == null || program.isClosed()) {
            throw new IllegalStateException("Program is not open in this PseudoForge tool");
        }
        return new CaptureState(program, lifetime, program.getModificationNumber());
    }

    synchronized boolean isOpen(CaptureState state) {
        return state != null && !disposed && programs.get(state.program()) == state.lifetime() &&
            !state.program().isClosed();
    }

    synchronized boolean isCurrent(CaptureState state) {
        return isOpen(state) && state.program().getModificationNumber() == state.modificationNumber();
    }

    synchronized void requireCurrent(CaptureState state) {
        if (!isCurrent(state)) {
            throw new IllegalStateException(
                "Program changed or closed during PseudoForge analysis; run analysis again");
        }
    }

    synchronized void put(CaptureState state, AnalysisSession session) {
        requireCurrent(state);
        if (!session.matches(state.program(), session.entryPoint())) {
            throw new IllegalArgumentException("Session does not belong to the captured program");
        }
        Map<Address, CachedSession> entries = state.lifetime().entries;
        entries.values().removeIf(cached -> !isCurrent(cached.state()));
        entries.put(session.entryPoint(), new CachedSession(state, session));
    }

    synchronized AnalysisSession get(Program program, Address entry) {
        ProgramSessions lifetime = programs.get(program);
        if (lifetime == null || entry == null) {
            return null;
        }
        CachedSession cached = lifetime.entries.get(entry);
        if (cached == null) {
            return null;
        }
        if (!isCurrent(cached.state()) || !cached.session().matches(program, entry)) {
            lifetime.entries.remove(entry);
            return null;
        }
        return cached.session();
    }

    synchronized boolean isCurrent(AnalysisSession session) {
        return session != null && get(session.program(), session.entryPoint()) == session;
    }

    synchronized CaptureState stateFor(AnalysisSession session) {
        return isCurrent(session)
                ? programs.get(session.program()).entries.get(session.entryPoint()).state() : null;
    }

    synchronized void remove(AnalysisSession session) {
        ProgramSessions lifetime = programs.get(session.program());
        if (lifetime != null) {
            lifetime.entries.computeIfPresent(session.entryPoint(),
                (entry, cached) -> cached.session() == session ? null : cached);
        }
    }

    record CaptureState(Program program, ProgramSessions lifetime, long modificationNumber) {
    }

    private static final class ProgramSessions {
        private final Map<Address, CachedSession> entries = new LinkedHashMap<>();
    }

    private record CachedSession(CaptureState state, AnalysisSession session) {
    }
}
