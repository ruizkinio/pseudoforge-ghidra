package pseudoforge.ghidra;

import static org.junit.Assert.*;

import java.util.LinkedHashMap;
import java.util.Map;

import javax.swing.KeyStroke;

import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.SourceInterpreter;
import org.objectweb.asm.tree.analysis.SourceValue;

import ghidra.framework.options.ActionTrigger;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.ToolOptions;

public class PseudoForgeActionNamesTest {
    @Test
    public void configuredActionIdsRegisterAndRoundTripThroughStockOptions() throws Exception {
        ClassNode plugin = new ClassNode();
        try (var input = PseudoForgePlugin.class.getResourceAsStream("PseudoForgePlugin.class")) {
            assertNotNull(input);
            new ClassReader(input).accept(plugin, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        }
        var register = plugin.methods.stream()
                .filter(method -> method.name.equals("registerActions") && method.desc.equals("()V"))
                .findFirst().orElseThrow();
        var frames = new Analyzer<>(new SourceInterpreter()).analyze(plugin.name, register);
        ToolOptions options = new ToolOptions("Key Bindings");
        Map<String, ActionTrigger> expected = new LinkedHashMap<>();
        for (int i = 0; i < register.instructions.size(); i++) {
            if (!(register.instructions.get(i) instanceof MethodInsnNode call) ||
                    !call.owner.equals(plugin.name) || !call.name.equals("addAction")) {
                continue;
            }
            // Read actual call arguments, not a second hand-maintained list of action IDs.
            int argumentCount = Type.getArgumentTypes(call.desc).length;
            assertTrue(argumentCount == 6 || argumentCount == 7);
            var frame = frames[i];
            String id = stringConstant(frame.getStack(frame.getStackSize() - argumentCount));
            assertNotNull(id);
            String binding = stringConstant(frame.getStack(frame.getStackSize() - 3));
            ActionTrigger trigger = null;
            if (binding != null) {
                KeyStroke keyStroke = KeyStroke.getKeyStroke(binding);
                assertNotNull(binding, keyStroke);
                trigger = new ActionTrigger(keyStroke);
            }
            String fullName = id + " (" + PseudoForgePlugin.class.getSimpleName() + ")";
            assertFalse("Duplicate action ID: " + id, expected.containsKey(fullName));
            options.registerOption(fullName, OptionType.ACTION_TRIGGER, trigger, null,
                "Key Binding for " + fullName);
            expected.put(fullName, trigger);
        }
        assertEquals(14, expected.size());
        ToolOptions restored = new ToolOptions(options.getXmlRoot(true));
        for (var entry : expected.entrySet()) {
            assertEquals(entry.getKey(), entry.getValue(),
                restored.getActionTrigger(entry.getKey(), null));
        }
    }

    private static String stringConstant(SourceValue value) {
        assertEquals("Action IDs and shortcuts must have one literal source", 1, value.insns.size());
        var instruction = value.insns.iterator().next();
        if (instruction.getOpcode() == Opcodes.ACONST_NULL) {
            return null;
        }
        assertTrue(instruction instanceof LdcInsnNode);
        Object constant = ((LdcInsnNode) instruction).cst;
        assertTrue(constant instanceof String);
        return (String) constant;
    }
}
