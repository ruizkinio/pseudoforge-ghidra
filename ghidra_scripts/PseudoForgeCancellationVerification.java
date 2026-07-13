// Runtime verification that EngineBridge cancellation terminates a live worker process.
//@category PseudoForge

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicReference;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;

import ghidra.app.script.GhidraScript;
import ghidra.util.task.TaskMonitor;
import pseudoforge.ghidra.EngineBridge;

public class PseudoForgeCancellationVerification extends GhidraScript {
    @Override
    public void run() throws Exception {
        Config config = Config.parse(getScriptArgs());
        end(true);
        EngineBridge bridge = new EngineBridge(config.pythonExecutable());
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread invocation = new Thread(() -> {
            try {
                JsonObject request = new JsonObject();
                request.addProperty("command", "ping");
                bridge.invoke(request, TaskMonitor.DUMMY);
            }
            catch (Throwable expected) {
                failure.set(expected);
            }
        }, "pseudoforge-cancellation-verification");
        invocation.start();

        long deadline = System.nanoTime() + 5_000_000_000L;
        while (!bridge.isRunning() && invocation.isAlive() && System.nanoTime() < deadline) {
            Thread.sleep(25);
        }
        require(bridge.isRunning(), "EngineBridge did not expose a live worker process");
        require(bridge.cancel(), "EngineBridge did not accept the cancellation request");
        invocation.join(5_000);
        require(!invocation.isAlive(), "Cancelled EngineBridge invocation did not terminate");
        require(!bridge.isRunning(), "EngineBridge still reports a live process after cancellation");
        require(failure.get() != null, "Cancelled invocation unexpectedly returned a response");

        JsonObject report = new JsonObject();
        report.addProperty("worker_started", true);
        report.addProperty("cancel_returned_true", true);
        report.addProperty("invocation_terminated", true);
        report.addProperty("bridge_idle", true);
        report.addProperty("error_type", failure.get().getClass().getSimpleName());
        report.addProperty("ok", true);
        if (config.reportPath() != null) {
            Files.createDirectories(config.reportPath().toAbsolutePath().getParent());
            Files.writeString(config.reportPath(),
                new GsonBuilder().setPrettyPrinting().create().toJson(report) + "\n",
                StandardCharsets.UTF_8);
        }
        println("PseudoForge cancellation verification complete: " + report);
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }

    private record Config(String pythonExecutable, Path reportPath) {
        static Config parse(String[] args) {
            String python = "";
            Path report = null;
            for (String argument : args) {
                if (argument.startsWith("--python=")) {
                    python = Path.of(argument.substring("--python=".length()))
                            .toAbsolutePath().toString();
                }
                else if (argument.startsWith("--report=")) {
                    report = Path.of(argument.substring("--report=".length())).toAbsolutePath();
                }
                else {
                    throw new IllegalArgumentException(
                        "Unknown cancellation verification option: " + argument);
                }
            }
            if (python.isBlank()) {
                throw new IllegalArgumentException("--python=<slow executable> is required");
            }
            return new Config(python, report);
        }
    }
}
