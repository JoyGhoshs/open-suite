package opensuite.ui;

import opensuite.core.ToolModule;
import opensuite.nuclei.NucleiTemplates;
import opensuite.nuclei.NucleiTemplates.Entry;

import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.SwingWorker;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ExecutionException;

final class TemplateCatalogTool implements ToolModule {
    private final JPanel panel = new JPanel(new BorderLayout(8, 8));
    private final JLabel status = new JLabel("Choose a local template folder. Templates are not executed.");
    private final JTextField filter = Ui.field("", 22);
    private final Rows rows = new Rows();
    private List<Entry> entries = List.of();
    private Path folder;
    private SwingWorker<NucleiTemplates.Load, Void> request;

    TemplateCatalogTool(Path cache) {
        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEADING));
        JButton choose = Ui.button("Choose folder…");
        JButton refresh = Ui.button("Refresh");
        refresh.setEnabled(false);
        controls.add(choose);
        controls.add(refresh);
        controls.add(new JLabel("Find by ID, name, or tag"));
        controls.add(filter);
        panel.add(controls, BorderLayout.NORTH);
        panel.add(status, BorderLayout.SOUTH);
        JTable table = new JTable(rows);
        table.setAutoCreateRowSorter(true);
        DefaultTableCellRenderer plainText = new DefaultTableCellRenderer();
        plainText.putClientProperty("html.disable", Boolean.TRUE);
        table.setDefaultRenderer(Object.class, plainText);
        panel.add(Ui.scroll(table), BorderLayout.CENTER);
        filter.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { applyFilter(); }
            @Override public void removeUpdate(DocumentEvent e) { applyFilter(); }
            @Override public void changedUpdate(DocumentEvent e) { applyFilter(); }
        });
        choose.addActionListener(event -> {
            JFileChooser picker = new JFileChooser(folder == null ? null : folder.toFile());
            picker.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
            if (picker.showOpenDialog(panel) == JFileChooser.APPROVE_OPTION) {
                folder = picker.getSelectedFile().toPath();
                load(cache, choose, refresh);
            }
        });
        refresh.addActionListener(event -> load(cache, choose, refresh));
    }

    @Override public String name() { return "Template Catalog"; }
    @Override public Tab[] tabs() { return new Tab[]{new Tab(name(), panel)}; }
    @Override public void shutdown() {
        if (request != null) request.cancel(true);
    }

    private void load(Path cache, JButton choose, JButton refresh) {
        if (request != null) return;
        Path selected = folder;
        choose.setEnabled(false);
        refresh.setEnabled(false);
        entries = List.of();
        applyFilter();
        status.setText("Indexing local template metadata…");
        request = new SwingWorker<>() {
            @Override protected NucleiTemplates.Load doInBackground() throws IOException {
                return NucleiTemplates.load(selected, cache, this::isCancelled);
            }

            @Override protected void done() {
                try {
                    if (isCancelled()) return;
                    NucleiTemplates.Load result = get();
                    entries = result.entries();
                    applyFilter();
                    status.setText(entries.size() + " templates indexed" + (result.problems().isEmpty() ? ""
                            : " · " + result.problems().size() + " indexing warnings"));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    status.setText("Indexing interrupted.");
                } catch (ExecutionException e) {
                    status.setText("Could not read the selected folder.");
                } finally {
                    request = null;
                    choose.setEnabled(true);
                    refresh.setEnabled(true);
                }
            }
        };
        request.execute();
    }

    private void applyFilter() {
        rows.entries = NucleiTemplates.select(entries, List.of(), List.of(), filter.getText());
        rows.fireTableDataChanged();
    }

    private static final class Rows extends AbstractTableModel {
        private static final String[] COLUMNS = {"ID", "Name", "Severity", "Tags"};
        private List<Entry> entries = List.of();

        @Override public int getRowCount() { return entries.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int column) { return COLUMNS[column]; }
        @Override public Object getValueAt(int row, int column) {
            Entry entry = entries.get(row);
            return switch (column) {
                case 0 -> entry.id();
                case 1 -> entry.name();
                case 2 -> entry.severity();
                default -> String.join(", ", entry.tags());
            };
        }
    }
}
