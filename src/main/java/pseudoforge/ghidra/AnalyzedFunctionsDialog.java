package pseudoforge.ghidra;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableRowSorter;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import docking.DialogComponentProvider;
import ghidra.util.HelpLocation;

/** Sortable, searchable chooser for persisted .forge function sections. */
public final class AnalyzedFunctionsDialog extends DialogComponentProvider {
    private final FunctionTableModel model;
    private final JTable table;
    private final TableRowSorter<FunctionTableModel> sorter;
    private JsonObject selected;

    public AnalyzedFunctionsDialog(JsonArray sections) {
        super("PseudoForge analyzed functions", true, true, true, false);
        model = new FunctionTableModel(sections);
        table = new JTable(model);
        sorter = new TableRowSorter<>(model);
        table.setRowSorter(sorter);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setPreferredScrollableViewportSize(new Dimension(850, 360));
        table.getColumnModel().getColumn(0).setPreferredWidth(150);
        table.getColumnModel().getColumn(1).setPreferredWidth(320);
        table.getColumnModel().getColumn(2).setPreferredWidth(320);
        table.getSelectionModel().addListSelectionListener(
            event -> setOkEnabled(table.getSelectedRow() >= 0));
        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent event) {
                if (event.getClickCount() == 2 && table.getSelectedRow() >= 0) {
                    okCallback();
                }
            }
        });

        JTextField filter = new JTextField(32);
        filter.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent event) {
                updateFilter(filter.getText());
            }

            @Override
            public void removeUpdate(DocumentEvent event) {
                updateFilter(filter.getText());
            }

            @Override
            public void changedUpdate(DocumentEvent event) {
                updateFilter(filter.getText());
            }
        });

        JPanel filterRow = new JPanel(new BorderLayout(8, 0));
        filterRow.add(new JLabel("Filter by address, name, or fingerprint:"), BorderLayout.WEST);
        filterRow.add(filter, BorderLayout.CENTER);

        JPanel panel = new JPanel(new BorderLayout(4, 8));
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        panel.add(filterRow, BorderLayout.NORTH);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        addWorkPanel(panel);
        addOKButton();
        addCancelButton();
        setOkEnabled(false);
        setRememberSize(false);
        setHelpLocation(new HelpLocation("PseudoForge", "Analyzed_functions"));

        if (model.getRowCount() > 0) {
            table.setRowSelectionInterval(0, 0);
        }
    }

    private void updateFilter(String text) {
        String value = text == null ? "" : text.trim();
        sorter.setRowFilter(value.isEmpty() ? null
                : RowFilter.regexFilter("(?i)" + Pattern.quote(value)));
        if (table.getRowCount() > 0 && table.getSelectedRow() < 0) {
            table.setRowSelectionInterval(0, 0);
        }
    }

    @Override
    protected void okCallback() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            setStatusText("Select an analyzed function");
            return;
        }
        selected = model.sectionAt(table.convertRowIndexToModel(viewRow));
        close();
    }

    public JsonObject selectedSection() {
        return selected;
    }

    private static final class FunctionTableModel extends AbstractTableModel {
        private static final String[] COLUMNS = { "Address", "Name", "Fingerprint" };
        private final List<JsonObject> sections = new ArrayList<>();

        FunctionTableModel(JsonArray input) {
            if (input == null) {
                return;
            }
            for (var element : input) {
                if (element.isJsonObject()) {
                    sections.add(element.getAsJsonObject());
                }
            }
        }

        @Override
        public int getRowCount() {
            return sections.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            JsonObject section = sections.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> "0x" + unsignedHex(section);
                case 1 -> text(section, "name");
                case 2 -> text(section, "fingerprint");
                default -> "";
            };
        }

        JsonObject sectionAt(int row) {
            return row < 0 || row >= sections.size() ? null : sections.get(row);
        }

        private static String unsignedHex(JsonObject section) {
            try {
                return new BigInteger(text(section, "ea")).toString(16).toUpperCase();
            }
            catch (NumberFormatException ignored) {
                return text(section, "ea");
            }
        }

        private static String text(JsonObject object, String key) {
            return object.has(key) && !object.get(key).isJsonNull()
                    ? object.get(key).getAsString() : "";
        }
    }
}
