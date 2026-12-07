package opensuite.ui;

import opensuite.agent.ApprovalBroker;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dialog;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Window;
import java.awt.event.KeyEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.nio.file.Path;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

final class ApprovalDialog implements ApprovalBroker {
    private static final ReentrantLock TURN = new ReentrantLock(true);
    private static final int WAIT_SECONDS = 180;
    private final Component parent;
    private final Path workspace;

    ApprovalDialog(Component parent, Path workspace) {
        this.parent = parent;
        this.workspace = workspace;
    }

    @Override public Decision decide(Request request) throws InterruptedException {
        if (SwingUtilities.isEventDispatchThread()) return Decision.DENY;
        if (!TURN.tryLock(WAIT_SECONDS, TimeUnit.SECONDS)) return Decision.DENY;
        var dialog = new AtomicReference<JDialog>();
        var task = new FutureTask<Decision>(() -> {
            Window owner = SwingUtilities.getWindowAncestor(parent);
            if (owner == null || !owner.isShowing()) return Decision.DENY;
            return show(owner, request, dialog);
        });
        SwingUtilities.invokeLater(task);
        try {
            return task.get(WAIT_SECONDS + 5L, TimeUnit.SECONDS);
        } catch (ExecutionException | TimeoutException e) {
            return Decision.DENY;
        } finally {
            task.cancel(false);
            SwingUtilities.invokeLater(() -> {
                JDialog prompt = dialog.get();
                if (prompt != null) prompt.dispose();
            });
            TURN.unlock();
        }
    }

    private Decision show(Window owner, Request request, AtomicReference<JDialog> holder) {
        var result = new AtomicReference<>(Decision.DENY);
        JDialog dialog = new JDialog(owner, "Approve tool call", Dialog.ModalityType.APPLICATION_MODAL);
        holder.set(dialog);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        Color stripe = switch (request.risk()) {
            case "ACTIVE", "EXEC" -> Ui.ERROR_RED;
            case "MODIFY", "WRITE" -> Ui.SEV_MEDIUM;
            default -> Theme.CONTROL;
        };

        JPanel root = new JPanel(new BorderLayout());
        root.setBackground(Theme.CARD);

        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setBackground(Theme.CARD);
        header.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 6, 1, 0, stripe),
                BorderFactory.createEmptyBorder(14, 16, 12, 16)));
        JLabel title = new JLabel(request.title());
        title.setFont(Ui.BOLD.deriveFont(Ui.BOLD.getSize2D() + 3f));
        JLabel who = new JLabel(request.origin() + " wants to run this tool");
        who.setFont(Ui.PLAIN);
        who.setForeground(Theme.MUTED);
        JPanel titles = new JPanel(new BorderLayout(0, 2));
        titles.setOpaque(false);
        titles.add(title, BorderLayout.NORTH);
        titles.add(who, BorderLayout.CENTER);
        JLabel chip = new JLabel(" " + effectText(request) + " ");
        chip.setOpaque(true);
        chip.setBackground(stripe);
        chip.setForeground(Color.WHITE);
        chip.setFont(Ui.BOLD);
        JPanel chipBox = new JPanel(new FlowLayout(FlowLayout.TRAILING, 0, 4));
        chipBox.setOpaque(false);
        chipBox.add(chip);
        header.add(titles, BorderLayout.CENTER);
        header.add(chipBox, BorderLayout.EAST);
        root.add(header, BorderLayout.NORTH);

        JPanel body = new JPanel(new BorderLayout(0, 10));
        body.setBackground(Theme.CARD);
        body.setBorder(BorderFactory.createEmptyBorder(12, 16, 8, 16));
        JTextArea reason = new JTextArea(request.reason().isBlank() ? "No task description was given." : request.reason());
        reason.setEditable(false);
        reason.setLineWrap(true);
        reason.setWrapStyleWord(true);
        reason.setOpaque(false);
        reason.setFont(Ui.PLAIN);
        reason.setBorder(BorderFactory.createTitledBorder("Why"));
        reason.setRows(Math.min(4, Math.max(2, request.reason().length() / 70 + 1)));
        JTextArea arguments = new JTextArea(ConversationView.pretty(request.arguments()));
        arguments.setEditable(false);
        arguments.setLineWrap(true);
        arguments.setFont(Ui.MONO);
        arguments.setBackground(Theme.SURFACE);
        arguments.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        arguments.setCaretPosition(0);
        JScrollPane argumentScroll = new JScrollPane(arguments);
        argumentScroll.setBorder(BorderFactory.createTitledBorder("Arguments"));
        argumentScroll.setPreferredSize(new Dimension(560, 190));
        JLabel scopeNote = new JLabel("Requests stay inside the project scope whatever you allow. Workspace: " + workspace);
        scopeNote.setFont(Ui.PLAIN);
        scopeNote.setForeground(Theme.MUTED);
        body.add(reason, BorderLayout.NORTH);
        body.add(argumentScroll, BorderLayout.CENTER);
        body.add(scopeNote, BorderLayout.SOUTH);
        root.add(body, BorderLayout.CENTER);

        JLabel countdown = new JLabel();
        countdown.setFont(Ui.PLAIN);
        countdown.setForeground(Theme.MUTED);
        JButton deny = Ui.button("Deny", "Refuse this call (Esc)");
        JButton always = Ui.button("Allow tool for this session", "Stop asking about this tool until the app restarts");
        JButton once = Ui.primaryButton("Allow once", "Run this call only");
        deny.addActionListener(event -> dialog.dispose());
        always.addActionListener(event -> {
            result.set(Decision.ALLOW_ALWAYS);
            dialog.dispose();
        });
        once.addActionListener(event -> {
            result.set(Decision.ALLOW_ONCE);
            dialog.dispose();
        });
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.TRAILING, 8, 0));
        buttons.setOpaque(false);
        buttons.add(deny);
        buttons.add(always);
        buttons.add(once);
        JPanel footer = new JPanel(new BorderLayout());
        footer.setBackground(Theme.SURFACE);
        footer.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER),
                BorderFactory.createEmptyBorder(10, 16, 10, 16)));
        footer.add(countdown, BorderLayout.WEST);
        footer.add(buttons, BorderLayout.EAST);
        root.add(footer, BorderLayout.SOUTH);

        dialog.setContentPane(root);
        JComponent pane = dialog.getRootPane();
        pane.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW).put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "deny");
        pane.getActionMap().put("deny", new AbstractAction() {
            @Override public void actionPerformed(java.awt.event.ActionEvent e) { dialog.dispose(); }
        });
        dialog.getRootPane().setDefaultButton(deny);
        dialog.pack();
        dialog.setMinimumSize(new Dimension(520, dialog.getHeight()));
        dialog.setLocationRelativeTo(owner);

        int[] left = {WAIT_SECONDS};
        countdown.setText("Denied automatically in " + left[0] + " s");
        Timer timer = new Timer(1000, event -> {
            left[0]--;
            countdown.setText("Denied automatically in " + left[0] + " s");
            if (left[0] <= 0) dialog.dispose();
        });
        dialog.addWindowListener(new WindowAdapter() {
            @Override public void windowClosed(WindowEvent e) { timer.stop(); }
            @Override public void windowOpened(WindowEvent e) { deny.requestFocusInWindow(); }
        });
        timer.start();
        owner.toFront();
        dialog.setVisible(true);
        return result.get();
    }

    private static String effectText(Request request) {
        return switch (request.risk()) {
            case "ACTIVE" -> "Contacts a target";
            case "EXEC" -> "Runs a program";
            case "MODIFY" -> "Changes the project";
            case "WRITE" -> "Writes a local file";
            default -> "Reads project data";
        };
    }
}
