package opensuite.ui;

import opensuite.agent.AgentConfig;
import opensuite.agent.AgentObserver;
import opensuite.agent.AgentPolicy;
import opensuite.agent.AgentProvider;
import opensuite.agent.AgentRun;
import opensuite.agent.ApprovalBroker;
import opensuite.agent.Attachments;
import opensuite.agent.ToolPermissions;
import opensuite.agent.ToolRegistry;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.ProjectOptions;
import opensuite.core.SuiteContext;
import opensuite.core.ToolModule;
import opensuite.core.TriageSummary;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Graphics;
import java.awt.GridLayout;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

public final class AgentTriageTool implements ToolModule {
    private static final int MAX_CONCURRENT_RUNS = 3;
    private static final int MAX_PROMPT = 8000;
    private static final String GOAL_PREFIX = "/goal";

    private enum Phase {
        READY("Ready", Theme.MUTED), RUNNING("Running", Theme.CONTROL), WAITING("Needs approval", Theme.ACCENT),
        DONE("Completed", Theme.OK), STOPPED("Stopped", Theme.MUTED), FAILED("Failed", Ui.ERROR_RED);

        final String label;
        final Color color;

        Phase(String label, Color color) {
            this.label = label;
            this.color = color;
        }
    }

    private record Chip(String label, String context) { }

    private static final class Assessment {
        final int number;
        final ConversationView view = new ConversationView();
        final List<AgentProvider.Message> history = new ArrayList<>();
        final List<Chip> chips = new ArrayList<>();
        String draft = "";
        String title = "New task";
        String historyEndpoint;
        Phase state = Phase.READY;
        SwingWorker<AgentRun.Result, Void> worker;
        int pending;
        int toolCalls;
        int budgetUsed;
        int budgetAllowed;

        Assessment(int number) { this.number = number; }

        @Override public String toString() { return title; }
    }

    private final JPanel panel = new JPanel(new BorderLayout());
    private final JComboBox<AgentConfig.Preset> preset = new JComboBox<>(AgentConfig.Preset.values());
    private final JComboBox<String> schema = new JComboBox<>(new String[]{"openai", "anthropic"});
    private final JTextField endpoint = Ui.field("", 30);
    private final JTextField model = Ui.field("", 30);
    private final JPasswordField key = new JPasswordField(30);
    private final DefaultListModel<Assessment> assessments = new DefaultListModel<>();
    private final JList<Assessment> tasks = new JList<>(assessments);
    private final JPanel deck = new JPanel(new CardLayout());
    private final JLabel status = new JLabel(" ");
    private final JLabel title = Ui.heading("New task");
    private final JLabel taskState = new JLabel();
    private final JLabel scopeLabel = new JLabel();
    private final JButton send = Ui.primaryButton("Send", "Run the agent on this task (Enter; Shift+Enter for a new line)");
    private final JButton counts = Ui.button("Send counts", "Send aggregate finding counts only, without the prompt or tools");
    private final JButton cancel = Ui.button("Stop", "Stop this task. Completed actions cannot be undone.");
    private final JButton settingsButton = Ui.button("Settings");
    private final JComboBox<AgentPolicy> policy = new JComboBox<>(AgentPolicy.values());
    private final JCheckBox goal = Ui.check("Goal mode", false);
    private final JTextArea task = new JTextArea(3, 38);
    private final JPanel chipRow = new JPanel(new FlowLayout(FlowLayout.LEADING, 6, 0));
    private final ToolPermissions permissions;
    private final Attachments attachments;
    private final Path workspace;
    private final Set<String> confirmed = new HashSet<>();
    private SuiteContext context;
    private ToolRegistry registry;
    private Assessment selected;
    private SuiteContext.ScopeListener scopeListener;

    public AgentTriageTool(Path workspace) {
        this(workspace, new Attachments());
    }

    public AgentTriageTool(Path workspace, Attachments attachments) {
        this.workspace = workspace.toAbsolutePath().normalize();
        this.attachments = attachments;
        AgentConfig config = AgentConfig.load();
        permissions = ToolPermissions.forAgent(config.policy);
        config.toolModes.forEach(permissions::set);
        preset.setSelectedItem(AgentConfig.Preset.of(config.preset));
        schema.setSelectedItem(config.schema);
        endpoint.setText(config.baseUrl);
        model.setText(config.model);
        policy.setSelectedItem(config.policy);
        preset.addActionListener(event -> {
            AgentConfig.Preset choice = (AgentConfig.Preset) preset.getSelectedItem();
            schema.setSelectedItem(choice.schema);
            endpoint.setText(choice.baseUrl);
            model.setText(choice.model);
            key.setText("");
        });
        policy.addActionListener(event -> permissions.setBase((AgentPolicy) policy.getSelectedItem()));
        policy.setToolTipText(Ui.tip("Auto asks before anything that writes, changes the project or contacts a target. "
                + "HITL asks before every call. Autonomous asks for nothing; requests still stay in scope."));

        panel.setBackground(Theme.CONTENT);
        panel.add(header(), BorderLayout.NORTH);
        JSplitPane layout = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, sidebar(), workspaceArea());
        layout.setDividerLocation(250);
        layout.setContinuousLayout(true);
        layout.setBorder(BorderFactory.createEmptyBorder());
        panel.add(layout, BorderLayout.CENTER);
        send.addActionListener(event -> send(true));
        counts.addActionListener(event -> send(false));
        cancel.addActionListener(event -> stop(selected));
        settingsButton.addActionListener(event -> openSettings());
        newTask();
    }

    private JComponent header() {
        JPanel bar = new JPanel(new BorderLayout(12, 0));
        bar.setBackground(Theme.HEADER);
        bar.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER),
                BorderFactory.createEmptyBorder(8, 12, 8, 12)));
        JLabel name = Ui.heading("Agent");
        JLabel subtitle = Ui.label("Plans a test, uses Open Suite tools, and asks before it acts");
        subtitle.setForeground(Theme.MUTED);
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEADING, 10, 0));
        left.setOpaque(false);
        left.add(name);
        left.add(subtitle);
        bar.add(left, BorderLayout.WEST);
        scopeLabel.setFont(Ui.PLAIN);
        status.setFont(Ui.PLAIN);
        status.setForeground(Theme.MUTED);
        JPanel right = new JPanel(new FlowLayout(FlowLayout.TRAILING, 12, 0));
        right.setOpaque(false);
        right.add(status);
        right.add(scopeLabel);
        right.add(settingsButton);
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    private JComponent sidebar() {
        JButton newTask = Ui.primaryButton("New task", "Start a separate task with its own conversation");
        newTask.addActionListener(event -> newTask());
        JPanel side = new JPanel(new BorderLayout(0, 8));
        side.setBackground(Theme.SURFACE);
        side.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        JPanel top = new JPanel(new BorderLayout(4, 0));
        top.setOpaque(false);
        top.add(Ui.heading("Tasks"), BorderLayout.WEST);
        top.add(newTask, BorderLayout.EAST);
        side.add(top, BorderLayout.NORTH);
        tasks.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        tasks.setCellRenderer(new TaskRenderer());
        tasks.setFixedCellHeight(-1);
        tasks.getAccessibleContext().setAccessibleName("Agent tasks");
        tasks.addListSelectionListener(event -> {
            if (!event.getValueIsAdjusting() && tasks.getSelectedValue() != null) select(tasks.getSelectedValue());
        });
        JPopupMenu menu = new JPopupMenu();
        JMenuItem rename = new JMenuItem("Rename task");
        rename.addActionListener(event -> renameSelected());
        JMenuItem copy = new JMenuItem("Copy transcript");
        copy.addActionListener(event -> {
            Assessment assessment = tasks.getSelectedValue();
            if (assessment == null) return;
            java.awt.Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new java.awt.datatransfer.StringSelection(assessment.view.transcript()), null);
            status.setText("Transcript copied");
        });
        JMenuItem remove = new JMenuItem("Delete task");
        remove.addActionListener(event -> deleteSelected());
        menu.add(rename);
        menu.add(copy);
        menu.add(remove);
        tasks.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { popup(e); }
            @Override public void mouseReleased(MouseEvent e) { popup(e); }

            private void popup(MouseEvent e) {
                if (!e.isPopupTrigger()) return;
                int row = tasks.locationToIndex(e.getPoint());
                if (row >= 0) tasks.setSelectedIndex(row);
                menu.show(tasks, e.getX(), e.getY());
            }
        });
        tasks.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_DELETE, 0), "delete-task");
        tasks.getActionMap().put("delete-task", new AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { deleteSelected(); }
        });
        side.add(Ui.scroll(tasks), BorderLayout.CENTER);
        side.setMinimumSize(new Dimension(180, 0));
        return side;
    }

    private JComponent workspaceArea() {
        JPanel area = new JPanel(new BorderLayout());
        area.setBackground(Theme.CONTENT);

        JPanel head = new JPanel(new BorderLayout(8, 0));
        head.setOpaque(false);
        head.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER),
                BorderFactory.createEmptyBorder(8, 12, 8, 12)));
        head.add(title, BorderLayout.CENTER);
        taskState.setFont(Ui.BOLD);
        head.add(taskState, BorderLayout.EAST);
        area.add(head, BorderLayout.NORTH);

        JLabel welcome = new JLabel("<html><div style='text-align:center'><b>Start a testing task</b><br>"
                + "Describe what to look at, for example: map the in-scope site and check the login flow.<br>"
                + "Attach requests or findings, or use Send to Agent from any tool.</div></html>", SwingConstants.CENTER);
        welcome.setForeground(Theme.MUTED);
        deck.setBackground(Theme.CONTENT);
        deck.add(welcome, "welcome");
        area.add(deck, BorderLayout.CENTER);

        task.setLineWrap(true);
        task.setWrapStyleWord(true);
        task.setFont(Ui.PLAIN);
        task.setMargin(new java.awt.Insets(6, 8, 6, 8));
        task.getAccessibleContext().setAccessibleName("Agent prompt");
        task.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), "send");
        task.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.CTRL_DOWN_MASK), "send");
        task.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, InputEvent.SHIFT_DOWN_MASK), "newline");
        task.getActionMap().put("send", new AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { if (send.isEnabled()) send(true); }
        });
        task.getActionMap().put("newline", new AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { task.replaceSelection("\n"); }
        });
        JButton attach = Ui.button("Attach", "Attach history entries or findings as context for this task");
        attach.addActionListener(event -> attachContext());
        goal.setToolTipText(Ui.tip("Keep working through tool calls until the goal is met. You can also start a prompt with /goal."));
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEADING, 8, 0));
        left.setOpaque(false);
        left.add(attach);
        left.add(Ui.label("Autonomy"));
        left.add(policy);
        left.add(goal);
        JPanel rightButtons = new JPanel(new FlowLayout(FlowLayout.TRAILING, 8, 0));
        rightButtons.setOpaque(false);
        rightButtons.add(counts);
        rightButtons.add(cancel);
        rightButtons.add(send);
        JPanel toolbar = new JPanel(new BorderLayout());
        toolbar.setOpaque(false);
        toolbar.add(left, BorderLayout.WEST);
        toolbar.add(rightButtons, BorderLayout.EAST);
        chipRow.setOpaque(false);
        JPanel composer = new JPanel(new BorderLayout(0, 6));
        composer.setBackground(Theme.SURFACE);
        composer.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER),
                BorderFactory.createEmptyBorder(8, 12, 10, 12)));
        JPanel upper = new JPanel(new BorderLayout(0, 6));
        upper.setOpaque(false);
        upper.add(chipRow, BorderLayout.NORTH);
        JScrollPane promptScroll = Ui.scroll(task);
        upper.add(promptScroll, BorderLayout.CENTER);
        composer.add(upper, BorderLayout.CENTER);
        composer.add(toolbar, BorderLayout.SOUTH);
        area.add(composer, BorderLayout.SOUTH);
        return area;
    }

    @Override public String name() { return "agent"; }
    @Override public Tab[] tabs() { return new Tab[]{new Tab("Agent", panel)}; }

    @Override public void init(SuiteContext ctx) {
        context = ctx;
        registry = ToolRegistry.full(ctx, workspace, attachments);
        scopeListener = () -> SwingUtilities.invokeLater(this::updateScope);
        ctx.addScopeListener(scopeListener);
        ctx.registerSink("agent", (service, request, response, caption) ->
                SwingUtilities.invokeLater(() -> receive(service, request, response, caption)));
        updateScope();
        updateControls();
    }

    @Override public void shutdown() {
        if (context != null) {
            if (scopeListener != null) context.removeScopeListener(scopeListener);
            context.unregisterSink("agent");
            context.setToolCount("agent", 0);
        }
        for (int i = 0; i < assessments.size(); i++) {
            SwingWorker<AgentRun.Result, Void> worker = assessments.get(i).worker;
            if (worker != null) worker.cancel(true);
        }
    }

    private void updateScope() {
        if (context == null) return;
        int rules = 0;
        for (var rule : context.scope().include()) if (rule.enabled) rules++;
        if (rules == 0) {
            scopeLabel.setText("Scope: empty, targets blocked");
            scopeLabel.setForeground(Ui.SEV_MEDIUM);
        } else {
            scopeLabel.setText("Scope: " + rules + (rules == 1 ? " rule" : " rules"));
            scopeLabel.setForeground(Theme.OK);
        }
    }

    private void receive(HttpService service, HttpMessage request, HttpMessage response, String caption) {
        Attachments.Item item = attachments.add(service, request, response, caption);
        Assessment target = selected;
        if (target == null || target.state == Phase.RUNNING || target.state == Phase.WAITING
                || !target.view.isEmpty() || !target.chips.isEmpty()) {
            newTask();
            target = selected;
        }
        String method = request == null ? "" : request.method();
        String path = request == null ? "/" : request.path();
        target.chips.add(new Chip("Attachment " + item.id() + ": " + method + " " + path,
                "attachment " + item.id() + " (" + (caption == null || caption.isBlank() ? "sent from another tool" : caption)
                        + "): " + method + " " + service.url() + path + "; read it with get_attachment"));
        renderChips();
        if (task.getText().isBlank()) task.setText("Explore this request and tell me what is worth testing.");
        task.requestFocusInWindow();
    }

    private void newTask() {
        int number = 1;
        for (int i = 0; i < assessments.size(); i++) number = Math.max(number, assessments.get(i).number + 1);
        Assessment assessment = new Assessment(number);
        deck.add(assessment.view, "task" + number);
        assessments.addElement(assessment);
        tasks.setSelectedValue(assessment, true);
        task.requestFocusInWindow();
    }

    private void select(Assessment assessment) {
        if (selected == assessment) return;
        if (selected != null) selected.draft = task.getText();
        selected = assessment;
        task.setText(selected.draft);
        goal.setSelected(false);
        renderChips();
        showDeck();
        updateControls();
    }

    private void showDeck() {
        ((CardLayout) deck.getLayout()).show(deck, selected.view.isEmpty() ? "welcome" : "task" + selected.number);
    }

    private void renameSelected() {
        Assessment assessment = tasks.getSelectedValue();
        if (assessment == null) return;
        Object name = JOptionPane.showInputDialog(panel, "Task name", "Rename task", JOptionPane.PLAIN_MESSAGE, null, null, assessment.title);
        if (name == null || name.toString().isBlank()) return;
        assessment.title = ConversationView.abbreviate(name.toString(), 60);
        refreshTask(assessment);
    }

    private void deleteSelected() {
        Assessment assessment = tasks.getSelectedValue();
        if (assessment == null) return;
        if (assessment.worker != null) {
            status.setText("Stop the task before deleting it");
            return;
        }
        if (!assessment.view.isEmpty() && JOptionPane.showConfirmDialog(panel, "Delete this task and its conversation?",
                "Delete task", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
        int index = assessments.indexOf(assessment);
        deck.remove(assessment.view);
        selected = null;
        assessments.removeElement(assessment);
        if (assessments.isEmpty()) newTask();
        else tasks.setSelectedIndex(Math.min(index, assessments.size() - 1));
    }

    private void renderChips() {
        chipRow.removeAll();
        for (Chip chip : new ArrayList<>(selected.chips)) {
            JButton button = new JButton(ConversationView.abbreviate(chip.label(), 48) + "  x");
            button.setFont(Ui.PLAIN);
            button.setFocusable(false);
            button.setToolTipText(Ui.tip("Remove from this task: " + chip.label()));
            button.addActionListener(event -> {
                selected.chips.remove(chip);
                renderChips();
            });
            chipRow.add(button);
        }
        chipRow.setVisible(!selected.chips.isEmpty());
        chipRow.revalidate();
        chipRow.repaint();
    }

    private void updateControls() {
        if (selected == null) return;
        title.setText(selected.title);
        taskState.setText(selected.state.label + (selected.toolCalls > 0 ? "  |  " + selected.toolCalls + " tool calls" : "")
                + (selected.budgetAllowed > 0 ? "  |  budget " + selected.budgetUsed + "/" + selected.budgetAllowed : ""));
        taskState.setForeground(selected.state.color);
        int running = 0;
        for (int i = 0; i < assessments.size(); i++) if (assessments.get(i).worker != null) running++;
        boolean idle = context != null && selected.worker == null && running < MAX_CONCURRENT_RUNS;
        send.setEnabled(idle);
        counts.setEnabled(idle);
        cancel.setEnabled(selected.worker != null);
        settingsButton.setEnabled(registry != null);
        int pending = 0;
        for (int i = 0; i < assessments.size(); i++) pending += assessments.get(i).pending;
        if (context != null) context.setToolCount("agent", pending);
    }

    private void refreshTask(Assessment assessment) {
        int index = assessments.indexOf(assessment);
        if (index >= 0) assessments.set(index, assessment);
        if (selected == assessment) {
            showDeck();
            updateControls();
        } else {
            updateControls();
        }
    }

    private AgentConfig settings() {
        var config = new AgentConfig();
        config.preset = ((AgentConfig.Preset) preset.getSelectedItem()).name();
        config.schema = (String) schema.getSelectedItem();
        config.baseUrl = endpoint.getText().strip();
        config.model = model.getText().strip();
        config.policy = (AgentPolicy) policy.getSelectedItem();
        config.toolModes.putAll(permissions.overrides());
        return config;
    }

    private void openSettings() {
        if (registry == null) return;
        JPanel options = new JPanel(new GridLayout(0, 2, 8, 6));
        addOption(options, "Preset", preset);
        addOption(options, "API schema", schema);
        addOption(options, "Base URL", endpoint);
        addOption(options, "Model", model);
        addOption(options, "API key (not saved)", key);
        JPanel modelPage = new JPanel(new BorderLayout());
        modelPage.add(options, BorderLayout.NORTH);
        JTextArea note = Ui.note("The API key stays in memory and is never written to disk. "
                + "Use an HTTPS endpoint, or HTTP on localhost for a local model. The model must support function calling to use tools.");
        modelPage.add(note, BorderLayout.CENTER);
        ToolPermissionsPanel permissionPage = new ToolPermissionsPanel(registry, permissions);
        JTabbedPane pages = new JTabbedPane();
        pages.addTab("Model", ToolPermissionsPanel.framed(modelPage));
        pages.addTab("Permissions", ToolPermissionsPanel.framed(permissionPage));
        pages.setPreferredSize(new Dimension(820, 420));
        Object[] choices = {"Close", "Save settings"};
        int choice = JOptionPane.showOptionDialog(panel, pages, "Agent settings", JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE, null, choices, choices[0]);
        policy.setSelectedItem(permissions.base());
        if (choice == 1) {
            try {
                settings().save();
                status.setText("Settings saved (without the API key)");
            } catch (IOException e) {
                status.setText("Could not save settings: " + e.getMessage());
            }
        }
    }

    private static void addOption(JPanel panel, String name, JComponent field) {
        JLabel label = Ui.label(name);
        label.setLabelFor(field);
        panel.add(label);
        panel.add(field);
    }

    private void attachContext() {
        if (context == null) return;
        List<LogEntry> entries = new ArrayList<>();
        List<LogEntry> all = context.store().all();
        for (int i = all.size() - 1; i >= 0 && entries.size() < 400; i--) {
            if (!ProjectOptions.AUDIT_TOOL.equals(all.get(i).tool())) entries.add(all.get(i));
        }
        List<Issue> issues = ToolRegistry.sortedIssues(context);
        JTable historyTable = new JTable(new AbstractTableModel() {
            private final String[] names = {"#", "Source", "Method", "URL", "Status"};
            @Override public int getRowCount() { return entries.size(); }
            @Override public int getColumnCount() { return names.length; }
            @Override public String getColumnName(int c) { return names[c]; }
            @Override public Object getValueAt(int r, int c) {
                LogEntry e = entries.get(r);
                return switch (c) {
                    case 0 -> e.number();
                    case 1 -> e.tool();
                    case 2 -> e.method();
                    case 3 -> e.url();
                    default -> e.status() > 0 ? e.status() : "";
                };
            }
        });
        JTable issueTable = new JTable(new AbstractTableModel() {
            private final String[] names = {"Id", "Severity", "Title", "Location"};
            @Override public int getRowCount() { return issues.size(); }
            @Override public int getColumnCount() { return names.length; }
            @Override public String getColumnName(int c) { return names[c]; }
            @Override public Object getValueAt(int r, int c) {
                Issue i = issues.get(r);
                return switch (c) {
                    case 0 -> r;
                    case 1 -> i.severity().label();
                    case 2 -> i.title();
                    default -> i.host() + i.path();
                };
            }
        });
        historyTable.getColumnModel().getColumn(0).setPreferredWidth(50);
        historyTable.getColumnModel().getColumn(3).setPreferredWidth(420);
        issueTable.getColumnModel().getColumn(2).setPreferredWidth(300);
        JTabbedPane pages = new JTabbedPane();
        pages.addTab("HTTP history (" + entries.size() + ")", Ui.scroll(historyTable));
        pages.addTab("Findings (" + issues.size() + ")", Ui.scroll(issueTable));
        pages.setPreferredSize(new Dimension(720, 360));
        if (JOptionPane.showConfirmDialog(panel, pages, "Attach context", JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) return;
        for (int row : historyTable.getSelectedRows()) {
            LogEntry e = entries.get(historyTable.convertRowIndexToModel(row));
            selected.chips.add(new Chip("#" + e.number() + " " + e.method() + " " + ConversationView.abbreviate(e.pathAndQuery(), 36),
                    "history entry " + e.number() + ": " + e.method() + " " + e.url() + (e.status() > 0 ? " (" + e.status() + ")" : "")));
        }
        for (int row : issueTable.getSelectedRows()) {
            int id = issueTable.convertRowIndexToModel(row);
            Issue i = issues.get(id);
            selected.chips.add(new Chip("Finding " + id + ": " + ConversationView.abbreviate(i.title(), 36),
                    "finding id " + id + ": " + i.title() + " (" + i.severity().label() + ") at " + i.host() + i.path()));
        }
        renderChips();
    }

    private void stop(Assessment assessment) {
        if (assessment != null && assessment.worker != null) assessment.worker.cancel(true);
    }

    private void resume(Assessment assessment, boolean widerBudget) {
        if (selected != assessment || assessment.worker != null) return;
        task.setText("Continue where you stopped. Finish the untested items from the plan and report.");
        goal.setSelected(widerBudget);
        send(true);
    }

    private String titleFor(String name) {
        var tool = registry == null ? null : registry.find(name);
        return tool == null ? name : tool.title();
    }

    private void send(boolean useTools) {
        if (context == null || selected == null || selected.worker != null) return;
        AgentConfig config = settings().resolved();
        if (config.baseUrl.isBlank() || config.model.isBlank()) {
            status.setText("Set a base URL and model in Settings first");
            return;
        }
        Assessment assessment = selected;
        String destination = config.schema + " " + config.baseUrl + " " + config.model;
        String typed = task.getText().strip();
        boolean goalMode = useTools && (goal.isSelected() || typed.startsWith(GOAL_PREFIX + " ") || typed.equals(GOAL_PREFIX));
        if (typed.startsWith(GOAL_PREFIX + " ") || typed.equals(GOAL_PREFIX)) typed = typed.substring(GOAL_PREFIX.length()).strip();
        String prompt = typed;
        if (useTools && (prompt.isBlank() || prompt.length() > MAX_PROMPT)) {
            status.setText("Enter a task of 1 to " + MAX_PROMPT + " characters");
            return;
        }
        if (useTools && assessment.historyEndpoint != null && !assessment.historyEndpoint.equals(destination)) {
            status.setText("Endpoint or model changed. Start a new task.");
            return;
        }
        List<String> attached = new ArrayList<>();
        StringBuilder full = new StringBuilder(prompt);
        if (useTools && !assessment.chips.isEmpty()) {
            full.append("\n\nAttached context:");
            for (Chip chip : assessment.chips) {
                attached.add(chip.label());
                full.append("\n- ").append(chip.context());
            }
        }
        String runPrompt = full.toString();
        List<AgentProvider.Message> history = useTools ? List.copyOf(assessment.history) : List.of();
        if (useTools && !confirmed.contains(destination)) {
            JTextArea warning = new JTextArea("Model endpoint: " + config.baseUrl + "\nModel: " + config.model
                    + "\n\nThe agent sends your prompt and the results of the tools it calls to this endpoint. "
                    + "Depending on what it does, that can include finding details, captured requests and responses, "
                    + "and responses from in-scope targets. Reports and snapshots stay on disk in:\n" + workspace
                    + "\n\nAutonomy is " + permissions.base() + ": " + permissions.base().hint()
                    + "\nTool results are untrusted data and cannot widen the project scope.", 11, 56);
            warning.setEditable(false);
            warning.setLineWrap(true);
            warning.setWrapStyleWord(true);
            warning.setCaretPosition(0);
            JCheckBox remember = new JCheckBox("Do not ask again for this endpoint and model in this session");
            JPanel box = new JPanel(new BorderLayout(0, 6));
            box.add(Ui.scroll(warning), BorderLayout.CENTER);
            box.add(remember, BorderLayout.SOUTH);
            if (JOptionPane.showConfirmDialog(panel, box, "Send task to model?",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) return;
            if (remember.isSelected()) confirmed.add(destination);
        }
        char[] password = key.getPassword();
        try {
            config.apiKey = new String(password).strip();
        } finally {
            Arrays.fill(password, '\0');
        }
        TriageSummary summary = useTools ? null : TriageSummary.fromIssues(context.issues());
        if (assessment.view.isEmpty()) {
            String name = useTools ? prompt.replaceAll("(?U)\\s+", " ") : "Finding counts";
            assessment.title = ConversationView.abbreviate(name, 40);
        }
        assessment.state = Phase.RUNNING;
        assessment.view.user(useTools ? (goalMode ? "/goal " : "") + prompt : "Sent aggregate finding counts only.", attached);
        if (useTools) {
            task.setText("");
            assessment.draft = "";
            assessment.chips.clear();
            renderChips();
            goal.setSelected(false);
        }
        showDeck();
        ApprovalBroker broker = brokerFor(assessment);
        AgentRun.Options options = goalMode ? AgentRun.Options.goal(() -> registry.describeScope()) : AgentRun.Options.standard();
        assessment.historyEndpoint = destination;
        assessment.budgetUsed = 0;
        assessment.budgetAllowed = 0;
        assessment.view.clearActions();
        SwingWorker<AgentRun.Result, Void> worker = new SwingWorker<>() {
            @Override protected AgentRun.Result doInBackground() throws Exception {
                AgentProvider provider = AgentProvider.create(config);
                if (!useTools) return new AgentRun.Result(provider.summarize(summary), List.of(), false, 0);
                return AgentRun.execute(provider, registry, () -> permissions, broker, runPrompt, history,
                        options, observerFor(assessment));
            }

            @Override protected void done() {
                try {
                    if (isCancelled()) {
                        assessment.state = Phase.STOPPED;
                        assessment.view.notice("Run stopped. Completed actions cannot be undone.");
                    } else {
                        AgentRun.Result outcome = get();
                        String reply = outcome.text();
                        if (useTools && !outcome.messages().isEmpty()) {
                            assessment.history.clear();
                            assessment.history.addAll(outcome.messages());
                        }
                        if (reply.isBlank()) assessment.view.notice("No final text returned by the model.");
                        else assessment.view.assistant(reply);
                        assessment.state = Phase.DONE;
                        if (outcome.exhausted()) {
                            assessment.view.action("The tool budget for this run was used up. Findings so far are kept. "
                                    + "Click Continue to carry on with a fresh budget, or raise the budget first if the task needs a lot more work.",
                                    List.of(
                                        new ConversationView.ActionChoice("Continue", "Resume with the normal tool budget", true, () -> resume(assessment, false)),
                                        new ConversationView.ActionChoice("Reset budget & continue", "Resume with a larger, extendable tool budget", false, () -> resume(assessment, true))));
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    assessment.state = Phase.STOPPED;
                } catch (ExecutionException e) {
                    assessment.state = Phase.FAILED;
                    assessment.view.error(e.getCause() instanceof IOException io ? io.getMessage()
                            : "Could not complete the model request.");
                } finally {
                    assessment.worker = null;
                    assessment.pending = 0;
                    refreshTask(assessment);
                }
            }
        };
        assessment.worker = worker;
        refreshTask(assessment);
        worker.execute();
    }

    private AgentObserver observerFor(Assessment assessment) {
        return new AgentObserver() {
            @Override public void assistant(String text) {
                SwingUtilities.invokeLater(() -> assessment.view.assistant(text));
            }

            @Override public void toolStarted(String id, String name, String arguments) {
                SwingUtilities.invokeLater(() -> {
                    int mark = id.indexOf('#');
                    String label = mark > 0 ? id.substring(0, mark) + ": " : "";
                    assessment.view.toolStarted(id, label + titleFor(name), name, arguments);
                    assessment.toolCalls++;
                    refreshTask(assessment);
                });
            }

            @Override public void toolFinished(String id, String name, Outcome outcome, String text, long millis) {
                SwingUtilities.invokeLater(() -> assessment.view.toolFinished(id, outcome, text, millis));
            }

            @Override public void subagent(String name, String state, String detail) {
                SwingUtilities.invokeLater(() -> assessment.view.notice("Subagent " + name + " " + state
                        + (detail.isBlank() ? "" : " (" + detail + ")")));
            }

            @Override public void plan(List<PlanItem> items) {
                SwingUtilities.invokeLater(() -> assessment.view.plan(items));
            }

            @Override public void budget(int used, int allowed) {
                SwingUtilities.invokeLater(() -> {
                    assessment.budgetUsed = used;
                    assessment.budgetAllowed = allowed;
                    refreshTask(assessment);
                });
            }
        };
    }

    private ApprovalBroker brokerFor(Assessment assessment) {
        ApprovalDialog dialog = new ApprovalDialog(panel, workspace);
        return request -> {
            SwingUtilities.invokeLater(() -> {
                assessment.pending++;
                assessment.state = Phase.WAITING;
                refreshTask(assessment);
            });
            ApprovalBroker.Decision decision = ApprovalBroker.Decision.DENY;
            try {
                decision = dialog.decide(request);
                return decision;
            } finally {
                ApprovalBroker.Decision made = decision;
                SwingUtilities.invokeLater(() -> {
                    assessment.view.decision(request.title(), switch (made) {
                        case ALLOW_ONCE -> "Allowed once";
                        case ALLOW_ALWAYS -> "Allowed for this session";
                        case DENY -> "Denied";
                    });
                    assessment.pending = Math.max(0, assessment.pending - 1);
                    if (assessment.worker != null) assessment.state = Phase.RUNNING;
                    refreshTask(assessment);
                });
            }
        };
    }

    private static final class TaskRenderer extends DefaultListCellRenderer {
        @Override public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                                                                boolean isSelected, boolean cellHasFocus) {
            Assessment assessment = (Assessment) value;
            JPanel row = new JPanel(new BorderLayout(8, 0));
            row.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
            row.setBackground(isSelected ? Theme.CONTROL_TINT : list.getBackground());
            JComponent dot = new JComponent() {
                @Override protected void paintComponent(Graphics g) {
                    g.setColor(assessment.state.color);
                    g.fillOval(0, 4, 9, 9);
                }
            };
            dot.setPreferredSize(new Dimension(10, 16));
            JLabel name = new JLabel(assessment.title);
            name.setFont(isSelected ? Ui.BOLD : Ui.PLAIN);
            name.setForeground(Theme.TEXT);
            JLabel meta = new JLabel(assessment.state.label
                    + (assessment.toolCalls > 0 ? " - " + assessment.toolCalls + " tool calls" : ""));
            meta.setFont(Ui.PLAIN);
            meta.setForeground(Theme.MUTED);
            JPanel text = new JPanel(new GridLayout(2, 1));
            text.setOpaque(false);
            text.add(name);
            text.add(meta);
            row.add(dot, BorderLayout.WEST);
            row.add(text, BorderLayout.CENTER);
            return row;
        }
    }
}
