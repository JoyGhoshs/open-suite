package opensuite.ui;

import opensuite.agent.AgentPolicy;
import opensuite.agent.AgentTool;
import opensuite.agent.ToolPermissions;
import opensuite.agent.ToolRegistry;

import javax.swing.BorderFactory;
import javax.swing.DefaultCellEditor;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.List;

final class ToolPermissionsPanel extends JPanel {
    private final ToolPermissions permissions;
    private final List<AgentTool> tools;
    private final JComboBox<AgentPolicy> base = new JComboBox<>(AgentPolicy.values());
    private final JLabel hint = new JLabel();
    private final Model model = new Model();

    ToolPermissionsPanel(ToolRegistry registry, ToolPermissions permissions) {
        super(new BorderLayout(0, 8));
        this.permissions = permissions;
        this.tools = registry.tools();
        base.setSelectedItem(permissions.base());
        hint.setText(Ui.sentence(permissions.base().hint()));
        hint.setFont(Ui.PLAIN);
        hint.setForeground(Theme.MUTED);

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEADING, 8, 0));
        top.add(Ui.label("Default autonomy"));
        top.add(base);
        JButton reset = Ui.button("Reset overrides", "Return every tool to what the default autonomy gives it");
        top.add(reset);
        JPanel header = new JPanel(new BorderLayout(0, 4));
        header.add(top, BorderLayout.NORTH);
        header.add(hint, BorderLayout.SOUTH);
        add(header, BorderLayout.NORTH);

        JTable table = new JTable(model);
        table.setRowHeight(Math.max(table.getRowHeight(), Ui.PLAIN.getSize() + 12));
        table.getColumnModel().getColumn(0).setPreferredWidth(190);
        table.getColumnModel().getColumn(1).setPreferredWidth(130);
        table.getColumnModel().getColumn(2).setPreferredWidth(80);
        table.getColumnModel().getColumn(3).setPreferredWidth(340);
        table.getColumnModel().getColumn(2).setCellEditor(new DefaultCellEditor(new JComboBox<>(ToolPermissions.Mode.values())));
        table.getAccessibleContext().setAccessibleName("Tool permissions");
        add(Ui.scroll(table), BorderLayout.CENTER);

        base.addActionListener(e -> {
            permissions.setBase((AgentPolicy) base.getSelectedItem());
            hint.setText(Ui.sentence(permissions.base().hint()));
            model.fireTableDataChanged();
        });
        reset.addActionListener(e -> {
            permissions.clear();
            model.fireTableDataChanged();
        });
    }

    private final class Model extends AbstractTableModel {
        private final String[] columns = {"Tool", "Kind", "Permission", "What it does"};

        @Override public int getRowCount() { return tools.size(); }
        @Override public int getColumnCount() { return columns.length; }
        @Override public String getColumnName(int column) { return columns[column]; }
        @Override public boolean isCellEditable(int row, int column) { return column == 2; }

        @Override public Object getValueAt(int row, int column) {
            AgentTool tool = tools.get(row);
            return switch (column) {
                case 0 -> tool.title();
                case 1 -> tool.effect().group();
                case 2 -> permissions.mode(tool);
                default -> tool.description();
            };
        }

        @Override public void setValueAt(Object value, int row, int column) {
            if (column != 2 || !(value instanceof ToolPermissions.Mode mode)) return;
            AgentTool tool = tools.get(row);
            permissions.set(tool.name(), mode == permissions.defaultMode(tool) ? null : mode);
            fireTableRowsUpdated(row, row);
        }
    }

    static JPanel framed(JPanel content) {
        content.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        return content;
    }
}
