package pseudoforge.ghidra;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.util.ArrayList;
import java.util.List;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import docking.DialogComponentProvider;
import ghidra.util.HelpLocation;

/** Explicit multi-select confirmation for validator-approved local/argument renames. */
public final class RenameSelectionDialog extends DialogComponentProvider {
    private final RenameTableModel model;
    private boolean accepted;

    public RenameSelectionDialog(JsonArray renames) {
        super("Apply PseudoForge renames", true, true, true, false);
        model = new RenameTableModel(renames);
        JTable table = new JTable(model);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(true);
        table.getColumnModel().getColumn(0).setMaxWidth(70);
        table.getColumnModel().getColumn(3).setMaxWidth(90);
        table.setPreferredScrollableViewportSize(new Dimension(950, 320));

        JPanel panel = new JPanel(new BorderLayout(4, 4));
        panel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        panel.add(new JLabel(
            "Only checked, apply-safe local and argument renames will be written to the Ghidra program."),
            BorderLayout.NORTH);
        panel.add(new JScrollPane(table), BorderLayout.CENTER);
        addWorkPanel(panel);
        addOKButton();
        addCancelButton();
        setRememberSize(false);
        setHelpLocation(new HelpLocation("PseudoForge", "Apply_selected_renames"));
    }

    @Override
    protected void okCallback() {
        if (model.selected().isEmpty()) {
            setStatusText("Select at least one rename or cancel");
            return;
        }
        accepted = true;
        close();
    }

    public List<JsonObject> selectedRenames() {
        return accepted ? model.selected() : List.of();
    }

    private static final class RenameTableModel extends AbstractTableModel {
        private static final String[] COLUMNS = {
            "Apply", "Current name", "Proposed name", "Kind", "Confidence", "Source", "Evidence"
        };
        private final List<Row> rows = new ArrayList<>();

        RenameTableModel(JsonArray renames) {
            if (renames == null) {
                return;
            }
            for (var element : renames) {
                if (!element.isJsonObject()) {
                    continue;
                }
                JsonObject rename = element.getAsJsonObject();
                String kind = text(rename, "kind");
                boolean apply = rename.has("apply") && rename.get("apply").getAsBoolean();
                if (apply && ("arg".equalsIgnoreCase(kind) || "lvar".equalsIgnoreCase(kind))) {
                    rows.add(new Row(true, rename));
                }
            }
        }

        @Override
        public int getRowCount() {
            return rows.size();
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
        public Class<?> getColumnClass(int column) {
            return column == 0 ? Boolean.class : String.class;
        }

        @Override
        public boolean isCellEditable(int row, int column) {
            return column == 0;
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            Row row = rows.get(rowIndex);
            JsonObject value = row.rename();
            return switch (columnIndex) {
                case 0 -> row.selected();
                case 1 -> text(value, "old");
                case 2 -> text(value, "new");
                case 3 -> text(value, "kind");
                case 4 -> value.has("confidence")
                        ? String.format("%.2f", value.get("confidence").getAsDouble()) : "";
                case 5 -> text(value, "source");
                case 6 -> text(value, "evidence");
                default -> "";
            };
        }

        @Override
        public void setValueAt(Object value, int rowIndex, int columnIndex) {
            if (columnIndex != 0) {
                return;
            }
            Row old = rows.get(rowIndex);
            rows.set(rowIndex, new Row(Boolean.TRUE.equals(value), old.rename()));
            fireTableCellUpdated(rowIndex, columnIndex);
        }

        List<JsonObject> selected() {
            return rows.stream().filter(Row::selected).map(Row::rename).toList();
        }

        private static String text(JsonObject object, String key) {
            return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : "";
        }
    }

    private record Row(boolean selected, JsonObject rename) {
    }

    private static String text(JsonObject object, String key) {
        return object.has(key) && !object.get(key).isJsonNull() ? object.get(key).getAsString() : "";
    }
}
