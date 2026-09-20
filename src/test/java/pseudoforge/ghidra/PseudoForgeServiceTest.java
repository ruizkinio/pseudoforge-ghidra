package pseudoforge.ghidra;

import static org.junit.Assert.*;

import org.junit.Test;

import ghidra.framework.plugintool.PluginInfo;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class PseudoForgeServiceTest {
    @Test
    public void existingFiveArgumentApiAlwaysDefaultsToDeterministic() throws Exception {
        RecordingService service = new RecordingService();
        TaskMonitor monitor = new TaskMonitorAdapter(true);
        assertEquals("result", service.analyzeFunction(null, null, "review_only", true, monitor));
        assertFalse(service.allowLlm);
        assertTrue(service.export);
        assertEquals("review_only", service.policy);
        assertSame(monitor, service.monitor);
    }

    @Test
    public void llmRequiresExplicitSixArgumentOptIn() throws Exception {
        RecordingService service = new RecordingService();
        service.analyzeFunction(null, null, "balanced", false, true, null);
        assertTrue(service.allowLlm);
        assertFalse(service.export);
        assertNull(service.monitor);
        service.analyzeFunction(null, null, "balanced", false, null);
        assertFalse(service.allowLlm);
    }

    @Test
    public void pluginAdvertisesTheService() {
        PluginInfo info = PseudoForgePlugin.class.getAnnotation(PluginInfo.class);
        assertArrayEquals(new Class<?>[] { PseudoForgeService.class }, info.servicesProvided());
        assertTrue(PseudoForgeService.class.isAssignableFrom(PseudoForgePlugin.class));
    }

    private static final class RecordingService implements PseudoForgeService {
        boolean allowLlm = true;
        boolean export;
        String policy;
        TaskMonitor monitor;

        @Override
        public String analyzeFunction(Program program, Function function, String policy,
                boolean export, boolean allowLlm, TaskMonitor monitor) {
            this.allowLlm = allowLlm;
            this.export = export;
            this.policy = policy;
            this.monitor = monitor;
            return "result";
        }

        @Override
        public String getCachedResult(Program program, Address entry) {
            return "";
        }

        @Override
        public boolean showCachedResult(Program program, Address entry) {
            return false;
        }

        @Override
        public boolean cancel() {
            return false;
        }
    }
}
