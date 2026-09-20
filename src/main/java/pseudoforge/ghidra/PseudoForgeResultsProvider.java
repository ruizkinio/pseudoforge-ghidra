package pseudoforge.ghidra;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.Highlighter;

import docking.WindowPosition;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.framework.plugintool.PluginTool;
import ghidra.util.Msg;
import ghidra.util.HelpLocation;

/** Dockable synchronized raw/cleaned review surface. */
public final class PseudoForgeResultsProvider extends ComponentProviderAdapter {
    private static final Highlighter.HighlightPainter MATCH_PAINTER =
        new DefaultHighlighter.DefaultHighlightPainter(new Color(255, 244, 156));
    private static final Highlighter.HighlightPainter CURRENT_PAINTER =
        new DefaultHighlighter.DefaultHighlightPainter(new Color(255, 184, 92));

    private final JPanel root = new JPanel(new BorderLayout(4, 4));
    private final JTextArea rawArea = textArea();
    private final JTextArea cleanedArea = textArea();
    private final JSplitPane splitPane;
    private final JLabel summaryLabel = new JLabel("No PseudoForge result loaded");
    private final JLabel matchLabel = new JLabel("0 matches");
    private final JTextField searchField = new JTextField(24);
    private final List<Match> matches = new ArrayList<>();

    private int matchIndex = -1;
    private String currentText = "";
    private String suggestedName = "pseudoforge-result.txt";

    public PseudoForgeResultsProvider(PluginTool tool, String owner) {
        super(tool, "PseudoForge Review", owner);
        splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
            titledScroll("Raw Ghidra pseudocode", rawArea),
            titledScroll("PseudoForge cleaned output", cleanedArea));
        splitPane.setResizeWeight(0.5);
        splitPane.setContinuousLayout(true);
        splitPane.setPreferredSize(new Dimension(1100, 650));

        root.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        root.add(buildTopRow(), BorderLayout.NORTH);
        root.add(splitPane, BorderLayout.CENTER);
        root.add(buildSearchRow(), BorderLayout.SOUTH);

        setDefaultWindowPosition(WindowPosition.BOTTOM);
        setTitle("PseudoForge Review");
        setHelpLocation(new HelpLocation("PseudoForge", "Review"));
        addToTool();
    }

    private JPanel buildTopRow() {
        JPanel panel = new JPanel(new BorderLayout(8, 0));
        panel.add(summaryLabel, BorderLayout.CENTER);
        JPanel buttons = new JPanel();
        JButton copy = new JButton("Copy cleaned");
        copy.addActionListener(event -> copyCleaned());
        JButton save = new JButton("Save as...");
        save.addActionListener(event -> saveAs());
        buttons.add(copy);
        buttons.add(save);
        panel.add(buttons, BorderLayout.EAST);
        return panel;
    }

    private JPanel buildSearchRow() {
        JPanel panel = new JPanel();
        panel.add(new JLabel("Search both panes:"));
        panel.add(searchField);
        JButton previous = new JButton("Previous");
        previous.addActionListener(event -> selectRelative(-1));
        JButton next = new JButton("Next");
        next.addActionListener(event -> selectRelative(1));
        panel.add(previous);
        panel.add(next);
        panel.add(matchLabel);
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent event) {
                rebuildMatches();
            }

            @Override
            public void removeUpdate(DocumentEvent event) {
                rebuildMatches();
            }

            @Override
            public void changedUpdate(DocumentEvent event) {
                rebuildMatches();
            }
        });
        searchField.addActionListener(event -> selectRelative(1));
        return panel;
    }

    private static JTextArea textArea() {
        JTextArea area = new JTextArea();
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setTabSize(4);
        area.setLineWrap(false);
        return area;
    }

    private static JScrollPane titledScroll(String title, JTextArea area) {
        JScrollPane scroll = new JScrollPane(area);
        scroll.setBorder(BorderFactory.createTitledBorder(title));
        return scroll;
    }

    @Override
    public JComponent getComponent() {
        return root;
    }

    public void showResult(String title, String raw, String cleaned, String summary,
            String filename, boolean sideBySide) {
        requireEdt();
        rawArea.setText(raw == null ? "" : raw);
        cleanedArea.setText(cleaned == null ? "" : cleaned);
        rawArea.setCaretPosition(0);
        cleanedArea.setCaretPosition(0);
        summaryLabel.setText(summary == null || summary.isBlank() ? title : summary);
        currentText = cleanedArea.getText();
        suggestedName = filename == null || filename.isBlank() ? "pseudoforge-result.txt" : filename;
        setTitle(title == null || title.isBlank() ? "PseudoForge Review" : title);
        if (sideBySide) {
            splitPane.setLeftComponent(titledScroll("Raw Ghidra pseudocode", rawArea));
            splitPane.setDividerLocation(0.5);
        }
        else {
            JPanel placeholder = new JPanel(new BorderLayout());
            placeholder.add(new JLabel("Raw pane hidden by preview setting", JLabel.CENTER));
            splitPane.setLeftComponent(placeholder);
            splitPane.setDividerLocation(0.0);
        }
        rebuildMatches();
        setVisible(true);
        toFront();
        SwingUtilities.invokeLater(() -> {
            if (isVisible()) {
                cleanedArea.requestFocusInWindow();
            }
        });
    }

    public void clearResult() {
        requireEdt();
        rawArea.setText("");
        cleanedArea.setText("");
        currentText = "";
        suggestedName = "pseudoforge-result.txt";
        summaryLabel.setText("No fresh PseudoForge result loaded");
        setTitle("PseudoForge Review");
        rebuildMatches();
        setVisible(false);
    }

    private static void requireEdt() {
        if (!SwingUtilities.isEventDispatchThread()) {
            throw new IllegalStateException("PseudoForge review UI must run on the EDT");
        }
    }

    private void copyCleaned() {
        Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new StringSelection(currentText), null);
        tool.setStatusInfo("PseudoForge cleaned output copied to clipboard");
    }

    private void saveAs() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save PseudoForge result");
        chooser.setSelectedFile(new File(suggestedName));
        if (chooser.showSaveDialog(root) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        try {
            Files.writeString(chooser.getSelectedFile().toPath(), currentText,
                StandardCharsets.UTF_8);
            tool.setStatusInfo("PseudoForge result saved to " + chooser.getSelectedFile());
        }
        catch (IOException error) {
            Msg.showError(this, root, "PseudoForge save failed", error.getMessage(), error);
        }
    }

    private void rebuildMatches() {
        clearHighlights(rawArea);
        clearHighlights(cleanedArea);
        matches.clear();
        matchIndex = -1;
        String needle = searchField.getText().toLowerCase(Locale.ROOT);
        if (needle.isBlank()) {
            matchLabel.setText("0 matches");
            return;
        }
        addMatches(rawArea, needle);
        addMatches(cleanedArea, needle);
        matchLabel.setText(matches.size() + (matches.size() == 1 ? " match" : " matches"));
        if (!matches.isEmpty()) {
            selectRelative(1);
        }
    }

    private void addMatches(JTextArea area, String needle) {
        String haystack = area.getText().toLowerCase(Locale.ROOT);
        int offset = 0;
        while ((offset = haystack.indexOf(needle, offset)) >= 0) {
            int end = offset + needle.length();
            try {
                Object tag = area.getHighlighter().addHighlight(offset, end, MATCH_PAINTER);
                matches.add(new Match(area, offset, end, tag));
            }
            catch (BadLocationException ignored) {
                break;
            }
            offset = Math.max(end, offset + 1);
        }
    }

    private void selectRelative(int delta) {
        if (matches.isEmpty()) {
            return;
        }
        if (matchIndex >= 0) {
            Match old = matches.get(matchIndex);
            old.area().getHighlighter().removeHighlight(old.tag());
            try {
                Object restored = old.area().getHighlighter()
                        .addHighlight(old.start(), old.end(), MATCH_PAINTER);
                matches.set(matchIndex, new Match(old.area(), old.start(), old.end(), restored));
            }
            catch (BadLocationException ignored) {
                // The text changed; the next search edit will rebuild all spans.
            }
        }
        matchIndex = Math.floorMod(matchIndex + delta, matches.size());
        Match current = matches.get(matchIndex);
        current.area().getHighlighter().removeHighlight(current.tag());
        try {
            Object currentTag = current.area().getHighlighter()
                    .addHighlight(current.start(), current.end(), CURRENT_PAINTER);
            matches.set(matchIndex,
                new Match(current.area(), current.start(), current.end(), currentTag));
        }
        catch (BadLocationException ignored) {
            return;
        }
        current.area().setCaretPosition(current.start());
        current.area().requestFocusInWindow();
        matchLabel.setText((matchIndex + 1) + " / " + matches.size());
    }

    private static void clearHighlights(JTextArea area) {
        area.getHighlighter().removeAllHighlights();
    }

    private record Match(JTextArea area, int start, int end, Object tag) {
    }
}
