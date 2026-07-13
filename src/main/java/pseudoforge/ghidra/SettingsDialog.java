package pseudoforge.ghidra;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import docking.DialogComponentProvider;
import ghidra.util.task.TaskMonitor;
import ghidra.util.HelpLocation;

/** Combined general/profile/preview/LLM configuration dialog. */
public final class SettingsDialog extends DialogComponentProvider {
    private static final String[] PROVIDERS = {
        "openai_compatible", "ollama", "lm_studio", "vllm", "llama_cpp",
        "openrouter", "chatgpt_oauth_via_codex_cli", "codex_cli",
        "claude_login_via_claude_cli", "claude_cli", "deepseek_api"
    };
    private static final Map<String, ProviderDefaults> PROVIDER_DEFAULTS = Map.ofEntries(
        Map.entry("openai_compatible", new ProviderDefaults(
            "https://api.openai.com/v1", "gpt-5-mini", "", true, true, false)),
        Map.entry("ollama", new ProviderDefaults(
            "http://localhost:11434/v1", "llama3.2", "", false, true, false)),
        Map.entry("lm_studio", new ProviderDefaults(
            "http://localhost:1234/v1", "local-model", "", false, true, false)),
        Map.entry("vllm", new ProviderDefaults(
            "http://localhost:8000/v1", "Qwen/Qwen2.5-1.5B-Instruct", "", false, true, false)),
        Map.entry("llama_cpp", new ProviderDefaults(
            "http://localhost:8080/v1", "local-model", "", false, true, false)),
        Map.entry("openrouter", new ProviderDefaults(
            "https://openrouter.ai/api/v1", "openrouter/auto", "", true, true, false)),
        Map.entry("chatgpt_oauth_via_codex_cli", new ProviderDefaults(
            "", "gpt-5-mini",
            "codex exec -m {model} --skip-git-repo-check --sandbox read-only " +
                "--output-last-message {output_file} -", false, false, true)),
        Map.entry("codex_cli", new ProviderDefaults(
            "", "gpt-5-mini",
            "codex exec -m {model} --skip-git-repo-check --sandbox read-only " +
                "--output-last-message {output_file} -", false, false, true)),
        Map.entry("claude_login_via_claude_cli", new ProviderDefaults(
            "", "claude-sonnet-4-6",
            "claude -p --model {model} --permission-mode dontAsk --output-format text " +
                "--no-session-persistence --tools \"\" --setting-sources project,local",
            false, false, true)),
        Map.entry("claude_cli", new ProviderDefaults(
            "", "claude-sonnet-4-6",
            "claude -p --model {model} --permission-mode dontAsk --output-format text " +
                "--no-session-persistence --tools \"\" --setting-sources project,local",
            false, false, true)),
        Map.entry("deepseek_api", new ProviderDefaults(
            "https://api.deepseek.com", "deepseek-v4-flash", "", true, true, false))
    );

    private final PseudoForgeSettings settings;
    private final EngineBridge bridge;
    private final Map<String, String> credentials = new LinkedHashMap<>();
    private final JTabbedPane tabs = new JTabbedPane();
    private final JTextField python = new JTextField(32);
    private final JTextField profileDirectory = new JTextField(32);
    private final JTextArea ruleDirectories = new JTextArea(4, 32);
    private final JComboBox<String> projectionPolicy = new JComboBox<>(
        new String[] { "review_only", "balanced", "aggressive_preview" });
    private final JComboBox<String> previewMode = new JComboBox<>(
        new String[] { "simple", "side_by_side" });
    private final JSpinner helperDepth = new JSpinner(new SpinnerNumberModel(2, 2, 4, 1));
    private final JSpinner decompilerTimeout = new JSpinner(new SpinnerNumberModel(60, 10, 600, 5));

    private final JCheckBox llmEnabled = new JCheckBox("Enable optional LLM rename assist");
    private final JComboBox<String> llmProvider = new JComboBox<>(PROVIDERS);
    private final JTextField llmBaseUrl = new JTextField(32);
    private final JComboBox<String> llmModel = new JComboBox<>();
    private final JPasswordField llmApiKey = new JPasswordField(32);
    private final JTextField llmCommand = new JTextField(32);
    private final JTextArea llmExtraHeaders = new JTextArea(3, 32);
    private final JSpinner llmTimeout = new JSpinner(new SpinnerNumberModel(60, 5, 600, 5));
    private final JButton discoverModels = new JButton("Discover models");

    private String credentialProvider = "";
    private boolean loadingProvider;

    public SettingsDialog(PseudoForgeSettings settings, EngineBridge bridge, boolean showLlmTab) {
        super("PseudoForge Settings", true, true, true, false);
        this.settings = settings;
        this.bridge = bridge;
        credentials.putAll(settings.llmCredentials());
        llmModel.setEditable(true);
        llmProvider.addActionListener(event -> providerChanged());
        discoverModels.addActionListener(event -> discoverModels(true));

        tabs.addTab("General", buildGeneralPanel());
        tabs.addTab("LLM rename assist", buildLlmPanel());
        tabs.setSelectedIndex(showLlmTab ? 1 : 0);
        tabs.setPreferredSize(new Dimension(720, 460));
        loadValues();
        addWorkPanel(tabs);
        addOKButton();
        addCancelButton();
        setRememberSize(false);
        setHelpLocation(new HelpLocation("PseudoForge", "Configure_LLM_rename_assist"));
        if (showLlmTab) {
            SwingUtilities.invokeLater(() -> discoverModels(false));
        }
    }

    private JPanel buildGeneralPanel() {
        JPanel form = formPanel();
        int row = 0;
        addRow(form, row++, "Python 3 executable:", python, null);

        JButton browse = new JButton("Browse...");
        browse.addActionListener(event -> chooseProfileDirectory());
        addRow(form, row++, "External profile directory:", profileDirectory, browse);

        JScrollPane rulesScroll = new JScrollPane(ruleDirectories);
        rulesScroll.setBorder(BorderFactory.createEtchedBorder());
        addRow(form, row++, "Additional rule directories:", rulesScroll, null);
        addRow(form, row++, "Last Analyze projection policy:", projectionPolicy, null);
        addRow(form, row++, "Preview mode:", previewMode, null);
        addRow(form, row++, "Focused helper depth (2-4):", helperDepth, null);
        addRow(form, row++, "Decompiler timeout (seconds):", decompilerTimeout, null);

        JLabel note = new JLabel(
            "Blank profile directory uses the complete profiles bundled with this extension.");
        GridBagConstraints constraints = constraints(0, row);
        constraints.gridwidth = 3;
        constraints.weighty = 1;
        constraints.anchor = GridBagConstraints.NORTHWEST;
        form.add(note, constraints);
        return wrap(form);
    }

    private JPanel buildLlmPanel() {
        JPanel form = formPanel();
        int row = 0;
        GridBagConstraints enabledConstraints = constraints(0, row++);
        enabledConstraints.gridwidth = 3;
        form.add(llmEnabled, enabledConstraints);
        addRow(form, row++, "Provider:", llmProvider, null);
        addRow(form, row++, "Base URL:", llmBaseUrl, null);
        addRow(form, row++, "Model:", llmModel, discoverModels);
        addRow(form, row++, "Provider API key:", llmApiKey, null);
        addRow(form, row++, "CLI command template:", llmCommand, null);
        addRow(form, row++, "Extra HTTP headers (JSON):",
            new JScrollPane(llmExtraHeaders), null);
        addRow(form, row++, "Provider timeout (seconds):", llmTimeout, null);

        JTextArea safety = new JTextArea(
            "Credentials are retained separately for each provider. Model discovery uses the " +
            "same bundled provider catalog/discovery implementation as upstream PseudoForge. " +
            "LLM output remains rename suggestions only: deterministic validation and explicit " +
            "selection are still mandatory.");
        safety.setEditable(false);
        safety.setOpaque(false);
        safety.setLineWrap(true);
        safety.setWrapStyleWord(true);
        GridBagConstraints safetyConstraints = constraints(0, row);
        safetyConstraints.gridwidth = 3;
        safetyConstraints.weighty = 1;
        safetyConstraints.fill = GridBagConstraints.BOTH;
        form.add(safety, safetyConstraints);
        return wrap(form);
    }

    private static JPanel formPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        return panel;
    }

    private static JPanel wrap(JPanel form) {
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(form, BorderLayout.CENTER);
        return panel;
    }

    private static void addRow(JPanel panel, int row, String label, java.awt.Component field,
            java.awt.Component trailing) {
        GridBagConstraints labelConstraints = constraints(0, row);
        labelConstraints.anchor = GridBagConstraints.EAST;
        panel.add(new JLabel(label), labelConstraints);

        GridBagConstraints fieldConstraints = constraints(1, row);
        fieldConstraints.weightx = 1;
        fieldConstraints.fill = GridBagConstraints.HORIZONTAL;
        panel.add(field, fieldConstraints);
        if (trailing != null) {
            panel.add(trailing, constraints(2, row));
        }
    }

    private static GridBagConstraints constraints(int x, int y) {
        GridBagConstraints result = new GridBagConstraints();
        result.gridx = x;
        result.gridy = y;
        result.insets = new Insets(4, 4, 4, 4);
        result.anchor = GridBagConstraints.WEST;
        return result;
    }

    private void chooseProfileDirectory() {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        chooser.setDialogTitle("Select PseudoForge profile directory");
        String current = profileDirectory.getText().trim();
        if (!current.isEmpty()) {
            chooser.setCurrentDirectory(new File(current));
        }
        if (chooser.showOpenDialog(tabs) == JFileChooser.APPROVE_OPTION) {
            profileDirectory.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private void loadValues() {
        python.setText(settings.pythonExecutable());
        profileDirectory.setText(settings.profileDirectory());
        ruleDirectories.setText(settings.ruleDirectoriesText());
        projectionPolicy.setSelectedItem(settings.projectionPolicy());
        previewMode.setSelectedItem(settings.previewMode());
        helperDepth.setValue(settings.helperDepth());
        decompilerTimeout.setValue(settings.decompilerTimeoutSeconds());
        llmEnabled.setSelected(settings.llmEnabled());

        loadingProvider = true;
        String provider = normalizeProvider(settings.llmProvider());
        llmProvider.setSelectedItem(provider);
        llmBaseUrl.setText(settings.llmBaseUrl());
        llmModel.addItem(settings.llmModel());
        llmModel.setSelectedItem(settings.llmModel());
        credentialProvider = provider;
        llmApiKey.setText(settings.llmApiKey(provider));
        llmCommand.setText(settings.llmCommandTemplate());
        llmExtraHeaders.setText(settings.llmExtraHeadersJson());
        llmTimeout.setValue(settings.llmTimeoutSeconds());
        loadingProvider = false;
        updateProviderControls();
    }

    private void providerChanged() {
        if (loadingProvider) {
            return;
        }
        rememberCredential();
        String provider = selectedProvider();
        ProviderDefaults defaults = defaults(provider);
        credentialProvider = provider;
        llmBaseUrl.setText(defaults.baseUrl());
        setModelChoices(new JsonArray(), defaults.model());
        llmCommand.setText(defaults.commandTemplate());
        llmApiKey.setText(credentials.getOrDefault(provider, settings.llmApiKey(provider)));
        updateProviderControls();
        discoverModels(false);
    }

    private void rememberCredential() {
        if (credentialProvider.isBlank()) {
            return;
        }
        String key = new String(llmApiKey.getPassword());
        if (key.isEmpty()) {
            credentials.remove(credentialProvider);
        }
        else {
            credentials.put(credentialProvider, key);
        }
    }

    private void updateProviderControls() {
        ProviderDefaults defaults = defaults(selectedProvider());
        llmBaseUrl.setEnabled(defaults.http());
        llmApiKey.setEnabled(defaults.requiresKey());
        llmCommand.setEnabled(defaults.cli());
    }

    private void discoverModels(boolean userRequested) {
        if (bridge == null || !discoverModels.isEnabled()) {
            return;
        }
        rememberCredential();
        String provider = selectedProvider();
        JsonObject request = new JsonObject();
        request.addProperty("command", "discover_models");
        request.addProperty("provider", provider);
        request.addProperty("base_url", llmBaseUrl.getText().trim());
        request.addProperty("api_key", credentials.getOrDefault(provider, ""));
        request.addProperty("timeout_seconds",
            Math.min(60, ((Number) llmTimeout.getValue()).intValue()));
        String current = selectedModel();
        discoverModels.setEnabled(false);
        if (userRequested) {
            setStatusText("Discovering models for " + provider + "...");
        }
        CompletableFuture.supplyAsync(() -> {
            try {
                return bridge.invoke(request, TaskMonitor.DUMMY);
            }
            catch (Exception error) {
                throw new CompletionException(error);
            }
        }).whenComplete((response, error) -> SwingUtilities.invokeLater(() -> {
            discoverModels.setEnabled(true);
            if (!provider.equals(selectedProvider())) {
                discoverModels(false);
                return;
            }
            if (error != null) {
                if (userRequested) {
                    setStatusText("Model discovery failed: " + rootMessage(error));
                }
                return;
            }
            setModelChoices(response.getAsJsonArray("models"), current);
            String warning = response.has("warning") ? response.get("warning").getAsString() : "";
            String source = response.has("source") ? response.get("source").getAsString() : "catalog";
            setStatusText(warning.isBlank() ? "Models loaded from " + source : warning);
        }));
    }

    private void setModelChoices(JsonArray models, String selected) {
        loadingProvider = true;
        llmModel.removeAllItems();
        if (models != null) {
            for (var model : models) {
                String value = model.getAsString();
                if (!value.isBlank()) {
                    llmModel.addItem(value);
                }
            }
        }
        String choice = selected == null || selected.isBlank() ? defaults(selectedProvider()).model()
                : selected;
        boolean present = false;
        for (int index = 0; index < llmModel.getItemCount(); index++) {
            present |= choice.equals(llmModel.getItemAt(index));
        }
        if (!present) {
            llmModel.insertItemAt(choice, 0);
        }
        llmModel.setSelectedItem(choice);
        loadingProvider = false;
    }

    private String selectedProvider() {
        return normalizeProvider(String.valueOf(llmProvider.getSelectedItem()));
    }

    private String selectedModel() {
        Object value = llmModel.isEditable() ? llmModel.getEditor().getItem()
                : llmModel.getSelectedItem();
        return value == null ? "" : value.toString().trim();
    }

    private static String normalizeProvider(String provider) {
        return "deepseek".equals(provider) ? "deepseek_api" : provider;
    }

    private static ProviderDefaults defaults(String provider) {
        return PROVIDER_DEFAULTS.getOrDefault(provider, PROVIDER_DEFAULTS.get("openai_compatible"));
    }

    private static String rootMessage(Throwable error) {
        Throwable current = error;
        while (current.getCause() != null) {
            current = current.getCause();
        }
        return current.getMessage() == null ? current.getClass().getSimpleName() : current.getMessage();
    }

    private static boolean existingDirectory(String value) {
        try {
            return Files.isDirectory(Path.of(value));
        }
        catch (InvalidPathException error) {
            return false;
        }
    }

    @Override
    protected void okCallback() {
        if (!discoverModels.isEnabled()) {
            setStatusText("Wait for model discovery to finish, or cancel the dialog");
            tabs.setSelectedIndex(1);
            return;
        }
        if (python.getText().isBlank()) {
            setStatusText("A Python 3 executable is required");
            tabs.setSelectedIndex(0);
            return;
        }
        String profile = profileDirectory.getText().trim();
        if (!profile.isEmpty() && !existingDirectory(profile)) {
            setStatusText("Profile path must be an existing directory");
            tabs.setSelectedIndex(0);
            return;
        }
        for (String line : ruleDirectories.getText().split("[\\r\\n]+")) {
            String rule = line.trim();
            if (!rule.isEmpty() && !existingDirectory(rule)) {
                setStatusText("Rule path must be an existing directory: " + rule);
                tabs.setSelectedIndex(0);
                return;
            }
        }

        rememberCredential();
        String provider = selectedProvider();
        ProviderDefaults defaults = defaults(provider);
        String model = selectedModel();
        if (model.isBlank()) {
            setStatusText("A model is required");
            tabs.setSelectedIndex(1);
            return;
        }
        if (llmEnabled.isSelected() && defaults.requiresKey() &&
            credentials.getOrDefault(provider, "").isBlank()) {
            setStatusText("An API key is required for " + provider);
            tabs.setSelectedIndex(1);
            return;
        }
        if (defaults.http() && llmBaseUrl.getText().isBlank()) {
            setStatusText("A base URL is required for " + provider);
            tabs.setSelectedIndex(1);
            return;
        }
        if (defaults.cli() && llmCommand.getText().isBlank()) {
            setStatusText("A command template is required for " + provider);
            tabs.setSelectedIndex(1);
            return;
        }
        try {
            JsonParser.parseString(llmExtraHeaders.getText()).getAsJsonObject();
        }
        catch (RuntimeException error) {
            setStatusText("Extra HTTP headers must be a JSON object");
            tabs.setSelectedIndex(1);
            return;
        }

        settings.setPythonExecutable(python.getText());
        settings.setProfileDirectory(profile);
        settings.setRuleDirectoriesText(ruleDirectories.getText());
        settings.setProjectionPolicy(String.valueOf(projectionPolicy.getSelectedItem()));
        settings.setPreviewMode(String.valueOf(previewMode.getSelectedItem()));
        settings.setHelperDepth(((Number) helperDepth.getValue()).intValue());
        settings.setDecompilerTimeoutSeconds(((Number) decompilerTimeout.getValue()).intValue());
        settings.setLlmEnabled(llmEnabled.isSelected());
        settings.setLlmProvider(provider);
        settings.setLlmBaseUrl(llmBaseUrl.getText().trim());
        settings.setLlmModel(model);
        settings.setLlmCredentials(credentials);
        settings.setLlmCommandTemplate(llmCommand.getText());
        settings.setLlmExtraHeadersJson(llmExtraHeaders.getText());
        settings.setLlmTimeoutSeconds(((Number) llmTimeout.getValue()).intValue());
        close();
    }

    @Override
    protected void cancelCallback() {
        if (!discoverModels.isEnabled() && bridge != null) {
            bridge.cancel();
        }
        super.cancelCallback();
    }

    private record ProviderDefaults(String baseUrl, String model, String commandTemplate,
            boolean requiresKey, boolean http, boolean cli) {
    }
}
