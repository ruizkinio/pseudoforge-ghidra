package pseudoforge.ghidra;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import generic.jar.ResourceFile;
import ghidra.framework.Application;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Runs the bundled CPython engine with a one-request JSON protocol. */
public final class EngineBridge {
    private static final Gson GSON = new Gson();
    private static final String MODULE_NAME = "PseudoForgeGhidra";
    private static final String WORKER_NAME = "pseudoforge_ghidra_worker.py";

    private final PseudoForgeSettings settings;
    private final String standalonePython;
    private final AtomicReference<Process> activeProcess = new AtomicReference<>();
    private final AtomicReference<Process> cancelledProcess = new AtomicReference<>();

    public EngineBridge(PseudoForgeSettings settings) {
        this.settings = settings;
        this.standalonePython = null;
    }

    /** Constructor for Ghidra headless scripts that do not have a PluginTool. */
    public EngineBridge(String pythonExecutable) {
        this.settings = null;
        this.standalonePython = pythonExecutable;
    }

    public JsonObject invoke(JsonObject request, TaskMonitor monitor)
            throws IOException, CancelledException {
        ResourceFile pythonData = Application.getModuleDataSubDirectory(MODULE_NAME, "python");
        File pythonDir = pythonData.getFile(true);
        File worker = new File(pythonDir, WORKER_NAME);
        if (!worker.isFile()) {
            throw new IOException("Bundled PseudoForge worker is missing: " + worker);
        }

        List<String> command = pythonCommand(
            settings == null ? standalonePython : settings.pythonExecutable());
        command.add("-B");
        command.add(worker.getAbsolutePath());
        ProcessBuilder builder = new ProcessBuilder(command);
        builder.directory(pythonDir);
        builder.environment().put("PYTHONUTF8", "1");
        builder.environment().put("PYTHONDONTWRITEBYTECODE", "1");
        builder.environment().put("PSEUDOFORGE_CONFIG_DIR",
            new File(Application.getUserSettingsDirectory(), "pseudoforge").getAbsolutePath());

        Process process = builder.start();
        if (!activeProcess.compareAndSet(null, process)) {
            process.destroyForcibly();
            throw new IOException("Another PseudoForge engine operation is already running");
        }

        CompletableFuture<String> stdout = readAsync(process.getInputStream());
        CompletableFuture<String> stderr = readAsync(process.getErrorStream());
        try {
            byte[] payload = GSON.toJson(request).getBytes(StandardCharsets.UTF_8);
            process.getOutputStream().write(payload);
            process.getOutputStream().write('\n');
            process.getOutputStream().close();

            while (!process.waitFor(100, TimeUnit.MILLISECONDS)) {
                if (monitor != null && monitor.isCancelled()) {
                    cancelledProcess.compareAndSet(null, process);
                    terminate(process);
                    throw new CancelledException();
                }
                checkCancelled(process, monitor, stdout, stderr);
            }
            checkCancelled(process, monitor, stdout, stderr);
            String output = awaitOutput(stdout, process, monitor, stderr).trim();
            String diagnostics = awaitOutput(stderr, process, monitor, stdout).trim();
            JsonObject response;
            try {
                response = JsonParser.parseString(output).getAsJsonObject();
            }
            catch (RuntimeException parseError) {
                throw new IOException("PseudoForge returned invalid JSON. " + summarize(diagnostics),
                    parseError);
            }
            if (!response.has("ok") || !response.get("ok").getAsBoolean()) {
                String error = response.has("error") ? response.get("error").getAsString()
                        : "unknown engine error";
                throw new IOException("PseudoForge engine failed: " + error + appendDiagnostics(diagnostics));
            }
            if (process.exitValue() != 0) {
                throw new IOException("PseudoForge engine exited with code " + process.exitValue() +
                    appendDiagnostics(diagnostics));
            }
            return response;
        }
        catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            terminate(process);
            throw new IOException("Interrupted while waiting for PseudoForge", interrupted);
        }
        finally {
            if (process.isAlive()) {
                terminate(process);
            }
            stdout.cancel(true);
            stderr.cancel(true);
            cancelledProcess.compareAndSet(process, null);
            activeProcess.compareAndSet(process, null);
        }
    }

    public boolean cancel() {
        Process process = activeProcess.get();
        if (process == null) {
            return false;
        }
        cancelledProcess.set(process);
        terminate(process);
        return true;
    }

    private void checkCancelled(Process process, TaskMonitor monitor,
            CompletableFuture<String> stdout, CompletableFuture<String> stderr)
            throws CancelledException {
        if (cancelledProcess.get() == process || (monitor != null && monitor.isCancelled())) {
            stdout.cancel(true);
            stderr.cancel(true);
            throw new CancelledException();
        }
    }

    private String awaitOutput(CompletableFuture<String> output, Process process,
            TaskMonitor monitor, CompletableFuture<String> companion)
            throws IOException, InterruptedException, CancelledException {
        while (true) {
            checkCancelled(process, monitor, output, companion);
            try {
                return output.get(100, TimeUnit.MILLISECONDS);
            }
            catch (TimeoutException waiting) {
                // Keep polling so an explicit cancel can never be hidden by a
                // descendant that inherited the worker's pipe descriptors.
            }
            catch (ExecutionException failed) {
                Throwable cause = failed.getCause();
                if (cause instanceof IOException ioError) {
                    throw ioError;
                }
                throw new IOException("Failed to read PseudoForge process output", cause);
            }
        }
    }

    private static void terminate(Process process) {
        if (process == null) {
            return;
        }
        List<ProcessHandle> descendants = process.toHandle().descendants().toList();
        closeQuietly(process.getOutputStream());
        descendants.forEach(ProcessHandle::destroy);
        process.destroy();
        try {
            waitForExit(process, descendants, 750);
        }
        catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
        descendants.forEach(handle -> {
            if (handle.isAlive()) {
                handle.destroyForcibly();
            }
        });
        if (process.isAlive()) {
            process.destroyForcibly();
        }
        try {
            waitForExit(process, descendants, 750);
        }
        catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
        // A descendant can inherit the worker's stdout/stderr descriptors. Closing
        // our read ends guarantees the asynchronous readers unblock even if the OS
        // has not reaped that descendant yet.
        closeQuietly(process.getInputStream());
        closeQuietly(process.getErrorStream());
    }

    private static void waitForExit(Process process, List<ProcessHandle> descendants,
            long timeoutMillis) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        while (process.isAlive() || descendants.stream().anyMatch(ProcessHandle::isAlive)) {
            if (System.nanoTime() >= deadline) {
                return;
            }
            Thread.sleep(20);
        }
    }

    private static void closeQuietly(java.io.Closeable stream) {
        try {
            stream.close();
        }
        catch (IOException ignored) {
            // Process termination is already in progress.
        }
    }

    public boolean isRunning() {
        Process process = activeProcess.get();
        return process != null && process.isAlive();
    }

    public Path workerPath() throws IOException {
        ResourceFile pythonData = Application.getModuleDataSubDirectory(MODULE_NAME, "python");
        return pythonData.getFile(true).toPath().resolve(WORKER_NAME);
    }

    private static CompletableFuture<String> readAsync(java.io.InputStream stream) {
        return CompletableFuture.supplyAsync(() -> {
            try (stream) {
                return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
            }
            catch (IOException error) {
                return "<stream read failed: " + error.getMessage() + ">";
            }
        });
    }

    private static List<String> pythonCommand(String configured) {
        List<String> command = new ArrayList<>();
        String executable = configured == null ? "" : configured.trim();
        if (executable.isEmpty()) {
            executable = System.getProperty("os.name", "").toLowerCase().contains("win")
                    ? "py" : "python3";
        }
        command.add(executable);
        if ("py".equalsIgnoreCase(executable) || executable.toLowerCase().endsWith("py.exe")) {
            command.add("-3");
        }
        return command;
    }

    private static String appendDiagnostics(String diagnostics) {
        return diagnostics == null || diagnostics.isBlank() ? ""
                : " (diagnostics: " + summarize(diagnostics) + ")";
    }

    private static String summarize(String value) {
        if (value == null) {
            return "";
        }
        String compact = value.replace('\r', ' ').replace('\n', ' ').trim();
        return compact.length() <= 800 ? compact : compact.substring(0, 800) + "...";
    }
}
