package pseudoforge.ghidra;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.PluginTool;

/** Persistent tool options shared by all PseudoForge actions. */
public final class PseudoForgeSettings {
    public static final String OPTIONS_NAME = "PseudoForge";
    private static final Gson GSON = new Gson();
    private static final Set<String> PROJECTION_POLICIES =
        Set.of("review_only", "balanced", "aggressive_preview");
    private static final Set<String> PREVIEW_MODES = Set.of("simple", "side_by_side");
    private static final Set<String> LLM_PROVIDERS = Set.of(
        "openai_compatible", "ollama", "lm_studio", "vllm", "llama_cpp",
        "openrouter", "chatgpt_oauth_via_codex_cli", "codex_cli",
        "claude_login_via_claude_cli", "claude_cli", "deepseek_api");

    private static final String PYTHON = "Python executable";
    private static final String PROFILE_DIR = "Profile directory";
    private static final String RULE_DIRS = "Additional rule directories";
    private static final String PROJECTION_POLICY = "Projection policy";
    private static final String PREVIEW_MODE = "Preview mode";
    private static final String HELPER_DEPTH = "Buffer helper depth";
    private static final String DECOMPILER_TIMEOUT = "Decompiler timeout seconds";
    private static final String LLM_ENABLED = "LLM rename assist enabled";
    private static final String LLM_PROVIDER = "LLM provider";
    private static final String LLM_BASE_URL = "LLM base URL";
    private static final String LLM_MODEL = "LLM model";
    private static final String LLM_API_KEY = "LLM API key";
    private static final String LLM_CREDENTIALS = "LLM provider credentials JSON";
    private static final String LLM_COMMAND = "LLM command template";
    private static final String LLM_EXTRA_HEADERS = "LLM extra headers JSON";
    private static final String LLM_TIMEOUT = "LLM timeout seconds";

    private final ToolOptions options;

    public PseudoForgeSettings(PluginTool tool) {
        options = tool.getOptions(OPTIONS_NAME);
        registerDefaults();
    }

    private void registerDefaults() {
        options.registerOption(PYTHON, defaultPython(), null,
            "Python 3.10+ executable used by the bundled deterministic engine");
        options.registerOption(PROFILE_DIR, "", null,
            "Optional external PseudoForge profile directory; blank uses bundled profiles");
        options.registerOption(RULE_DIRS, "", null,
            "Additional deterministic rule directories, one per line");
        options.registerOption(PROJECTION_POLICY, "balanced", null,
            "Cleanup projection policy: review_only, balanced, or aggressive_preview");
        options.registerOption(PREVIEW_MODE, "simple", null,
            "Preview mode: simple or side_by_side");
        options.registerOption(HELPER_DEPTH, 2, null,
            "Maximum helper-call depth for focused buffer contract analysis");
        options.registerOption(DECOMPILER_TIMEOUT, 60, null,
            "Per-function Ghidra decompiler timeout in seconds");
        options.registerOption(LLM_ENABLED, false, null,
            "Enable optional rename suggestions; deterministic validation remains mandatory");
        options.registerOption(LLM_PROVIDER, "openai_compatible", null,
            "PseudoForge provider identifier");
        options.registerOption(LLM_BASE_URL, "https://api.openai.com/v1", null,
            "OpenAI-compatible provider base URL");
        options.registerOption(LLM_MODEL, "gpt-5-mini", null, "Provider model name");
        options.registerOption(LLM_API_KEY, "", null,
            "Legacy current-provider API key; provider-specific credentials are preferred");
        options.registerOption(LLM_CREDENTIALS, "{}", null,
            "Provider-specific API keys stored in the Ghidra tool configuration");
        options.registerOption(LLM_COMMAND, "", null,
            "Optional CLI-provider command template");
        options.registerOption(LLM_EXTRA_HEADERS, "{}", null,
            "Optional provider HTTP headers as a JSON object");
        options.registerOption(LLM_TIMEOUT, 60, null, "Provider timeout in seconds");
    }

    private static String defaultPython() {
        return System.getProperty("os.name", "").toLowerCase().contains("win") ? "py" : "python3";
    }

    public ToolOptions options() {
        return options;
    }

    public String pythonExecutable() {
        return options.getString(PYTHON, defaultPython()).trim();
    }

    public void setPythonExecutable(String value) {
        options.setString(PYTHON, value == null ? "" : value.trim());
    }

    public String profileDirectory() {
        return options.getString(PROFILE_DIR, "").trim();
    }

    public void setProfileDirectory(String value) {
        options.setString(PROFILE_DIR, value == null ? "" : value.trim());
    }

    public String ruleDirectoriesText() {
        return options.getString(RULE_DIRS, "");
    }

    public void setRuleDirectoriesText(String value) {
        options.setString(RULE_DIRS, value == null ? "" : value);
    }

    public List<String> ruleDirectories() {
        List<String> result = new ArrayList<>();
        for (String item : ruleDirectoriesText().split("[\\r\\n]+")) {
            String value = item.trim();
            if (!value.isEmpty() && !result.contains(value)) {
                result.add(value);
            }
        }
        return result;
    }

    public String projectionPolicy() {
        String value = options.getString(PROJECTION_POLICY, "balanced");
        return PROJECTION_POLICIES.contains(value) ? value : "balanced";
    }

    public void setProjectionPolicy(String value) {
        options.setString(PROJECTION_POLICY,
            PROJECTION_POLICIES.contains(value) ? value : "balanced");
    }

    public String previewMode() {
        String value = options.getString(PREVIEW_MODE, "simple");
        // Accept the early Ghidra-port spelling while exposing the upstream name.
        value = "cleaned_only".equals(value) ? "simple" : value;
        return PREVIEW_MODES.contains(value) ? value : "simple";
    }

    public void setPreviewMode(String value) {
        options.setString(PREVIEW_MODE, PREVIEW_MODES.contains(value) ? value : "simple");
    }

    public int helperDepth() {
        return Math.max(2, Math.min(4, options.getInt(HELPER_DEPTH, 2)));
    }

    public void setHelperDepth(int value) {
        options.setInt(HELPER_DEPTH, Math.max(2, Math.min(4, value)));
    }

    public int decompilerTimeoutSeconds() {
        return Math.max(10, Math.min(600, options.getInt(DECOMPILER_TIMEOUT, 60)));
    }

    public void setDecompilerTimeoutSeconds(int value) {
        options.setInt(DECOMPILER_TIMEOUT, Math.max(10, Math.min(600, value)));
    }

    public boolean llmEnabled() {
        return options.getBoolean(LLM_ENABLED, false);
    }

    public void setLlmEnabled(boolean value) {
        options.setBoolean(LLM_ENABLED, value);
    }

    public String llmProvider() {
        String value = options.getString(LLM_PROVIDER, "openai_compatible");
        value = "deepseek".equals(value) ? "deepseek_api" : value;
        return LLM_PROVIDERS.contains(value) ? value : "openai_compatible";
    }

    public void setLlmProvider(String value) {
        String normalized = "deepseek".equals(value) ? "deepseek_api" : value;
        options.setString(LLM_PROVIDER,
            LLM_PROVIDERS.contains(normalized) ? normalized : "openai_compatible");
    }

    public String llmBaseUrl() {
        return options.getString(LLM_BASE_URL, "https://api.openai.com/v1");
    }

    public void setLlmBaseUrl(String value) {
        options.setString(LLM_BASE_URL, value);
    }

    public String llmModel() {
        return options.getString(LLM_MODEL, "gpt-5-mini");
    }

    public void setLlmModel(String value) {
        options.setString(LLM_MODEL, value);
    }

    public String llmApiKey() {
        return llmApiKey(llmProvider());
    }

    public void setLlmApiKey(String value) {
        setLlmApiKey(llmProvider(), value);
    }

    public String llmApiKey(String provider) {
        String normalized = provider == null ? "" : provider.trim();
        Map<String, String> credentials = llmCredentials();
        if (credentials.containsKey(normalized)) {
            return credentials.get(normalized);
        }
        if (normalized.equals(llmProvider())) {
            return options.getString(LLM_API_KEY, "");
        }
        return "";
    }

    public void setLlmApiKey(String provider, String value) {
        String normalized = provider == null ? "" : provider.trim();
        if (normalized.isEmpty()) {
            return;
        }
        Map<String, String> credentials = llmCredentials();
        String key = value == null ? "" : value;
        if (key.isEmpty()) {
            credentials.remove(normalized);
        }
        else {
            credentials.put(normalized, key);
        }
        options.setString(LLM_CREDENTIALS, GSON.toJson(credentials));
        if (normalized.equals(llmProvider())) {
            options.setString(LLM_API_KEY, key);
        }
    }

    public Map<String, String> llmCredentials() {
        Map<String, String> result = new LinkedHashMap<>();
        String raw = options.getString(LLM_CREDENTIALS, "{}");
        try {
            JsonObject object = JsonParser.parseString(raw).getAsJsonObject();
            for (var entry : object.entrySet()) {
                if (!entry.getValue().isJsonNull()) {
                    String provider = "deepseek".equals(entry.getKey())
                            ? "deepseek_api" : entry.getKey();
                    result.put(provider, entry.getValue().getAsString());
                }
            }
        }
        catch (RuntimeException ignored) {
            // Invalid user-edited option data is treated as an empty credential map.
        }
        return result;
    }

    public void setLlmCredentials(Map<String, String> values) {
        Map<String, String> cleaned = new LinkedHashMap<>();
        if (values != null) {
            for (var entry : values.entrySet()) {
                String provider = entry.getKey() == null ? "" : entry.getKey().trim();
                String key = entry.getValue() == null ? "" : entry.getValue();
                if (!provider.isEmpty() && !key.isEmpty()) {
                    cleaned.put(provider, key);
                }
            }
        }
        options.setString(LLM_CREDENTIALS, GSON.toJson(cleaned));
        options.setString(LLM_API_KEY, cleaned.getOrDefault(llmProvider(), ""));
    }

    public String llmCommandTemplate() {
        return options.getString(LLM_COMMAND, "");
    }

    public void setLlmCommandTemplate(String value) {
        options.setString(LLM_COMMAND, value);
    }

    public String llmExtraHeadersJson() {
        return options.getString(LLM_EXTRA_HEADERS, "{}");
    }

    public void setLlmExtraHeadersJson(String value) {
        options.setString(LLM_EXTRA_HEADERS, value == null ? "{}" : value.trim());
    }

    public int llmTimeoutSeconds() {
        return Math.max(5, Math.min(600, options.getInt(LLM_TIMEOUT, 60)));
    }

    public void setLlmTimeoutSeconds(int value) {
        options.setInt(LLM_TIMEOUT, Math.max(5, Math.min(600, value)));
    }

    public JsonObject engineOptions() {
        JsonObject result = new JsonObject();
        result.addProperty("profile_dir", profileDirectory());
        result.addProperty("projection_policy", projectionPolicy());
        result.addProperty("helper_depth", helperDepth());
        JsonArray ruleDirs = new JsonArray();
        ruleDirectories().forEach(ruleDirs::add);
        result.add("rule_dirs", ruleDirs);

        JsonObject llm = new JsonObject();
        llm.addProperty("enabled", llmEnabled());
        llm.addProperty("provider", llmProvider());
        llm.addProperty("base_url", llmBaseUrl());
        llm.addProperty("model", llmModel());
        llm.addProperty("api_key", llmApiKey());
        llm.addProperty("command_template", llmCommandTemplate());
        llm.addProperty("timeout_seconds", llmTimeoutSeconds());
        try {
            JsonObject headers = JsonParser.parseString(llmExtraHeadersJson()).getAsJsonObject();
            llm.add("extra_headers", headers);
        }
        catch (RuntimeException ignored) {
            llm.add("extra_headers", new JsonObject());
        }
        result.add("llm", llm);
        return result;
    }

    public String maskedApiKey() {
        String key = llmApiKey();
        if (key.isEmpty()) {
            return "(not set)";
        }
        if (key.length() <= 8) {
            return "*".repeat(key.length());
        }
        return key.substring(0, 4) + "..." + key.substring(key.length() - 4);
    }
}
