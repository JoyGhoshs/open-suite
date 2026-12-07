package opensuite.ui;

import opensuite.agent.AgentObserver;
import opensuite.spider.Cdp.JsonValue;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.ScrollPaneConstants;
import javax.swing.Scrollable;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Insets;
import java.awt.LayoutManager;
import java.awt.Rectangle;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

final class ConversationView extends JPanel {
    private static final int RESULT_DISPLAY_CHARS = 8000;
    private static final int CONTENT_WIDTH = 980;

    private final Column column = new Column();
    private final JScrollPane scroll = new JScrollPane(column);
    private final JPanel planPanel = new JPanel();
    private final Map<String, ToolCard> tools = new HashMap<>();
    private final List<JComponent> actions = new ArrayList<>();
    private final StringBuilder transcript = new StringBuilder();
    private boolean planOpen = true;
    private int toolCount;
    private int cardCount;

    ConversationView() {
        super(new BorderLayout());
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        scroll.getViewport().setBackground(Theme.CONTENT);
        planPanel.setLayout(new BoxLayout(planPanel, BoxLayout.Y_AXIS));
        planPanel.setBackground(Theme.SURFACE);
        planPanel.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER),
                BorderFactory.createEmptyBorder(6, 14, 8, 14)));
        planPanel.setVisible(false);
        add(planPanel, BorderLayout.NORTH);
        add(scroll, BorderLayout.CENTER);
    }

    boolean isEmpty() { return cardCount == 0; }

    int toolCount() { return toolCount; }

    String transcript() { return transcript.toString(); }

    void user(String text, List<String> attachments) {
        transcript.append("You: ").append(text).append("\n");
        for (String item : attachments) transcript.append("  attached: ").append(item).append("\n");
        transcript.append('\n');
        JPanel card = card(Theme.SURFACE, true);
        card.add(caption("You"), BorderLayout.NORTH);
        JPanel body = new JPanel(new BorderLayout(0, 4));
        body.setOpaque(false);
        Markdown.Pane pane = new Markdown.Pane();
        Markdown.renderPlain(pane, text);
        body.add(pane, BorderLayout.CENTER);
        if (!attachments.isEmpty()) {
            JTextArea list = new JTextArea(String.join("\n", attachments));
            list.setEditable(false);
            list.setOpaque(false);
            list.setFont(Ui.MONO);
            list.setForeground(Theme.MUTED);
            list.setLineWrap(true);
            list.setBorder(BorderFactory.createEmptyBorder(4, 0, 0, 0));
            body.add(list, BorderLayout.SOUTH);
        }
        card.add(body, BorderLayout.CENTER);
        append(card);
    }

    void assistant(String markdown) {
        transcript.append("Agent: ").append(markdown).append("\n\n");
        JPanel card = card(Theme.CONTENT, false);
        card.add(caption("Agent"), BorderLayout.NORTH);
        Markdown.Pane pane = new Markdown.Pane();
        Markdown.render(pane, markdown);
        card.add(pane, BorderLayout.CENTER);
        append(card);
    }

    void notice(String text) {
        transcript.append(text).append("\n\n");
        JPanel card = card(Theme.CONTENT, false);
        JLabel label = new JLabel("<html><i>" + Markdown.escape(text).replace("\n", "<br>") + "</i></html>");
        label.setFont(Ui.PLAIN);
        label.setForeground(Theme.MUTED);
        card.add(label, BorderLayout.CENTER);
        append(card);
    }

    void error(String text) {
        transcript.append("Request failed: ").append(text).append("\n\n");
        JPanel card = card(Theme.CONTENT, true);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 3, 0, 0, Ui.ERROR_RED), BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        card.add(caption("Request failed"), BorderLayout.NORTH);
        Markdown.Pane pane = new Markdown.Pane();
        Markdown.renderPlain(pane, text);
        card.add(pane, BorderLayout.CENTER);
        append(card);
    }

    void decision(String title, String text) {
        transcript.append("Approval: ").append(title).append(" - ").append(text).append("\n\n");
        JPanel card = card(Theme.CONTENT, false);
        JLabel label = new JLabel("Approval for " + title + ": " + text);
        label.setFont(Ui.PLAIN);
        label.setForeground(text.startsWith("Denied") ? Ui.SEV_MEDIUM : Theme.MUTED);
        card.add(label, BorderLayout.CENTER);
        append(card);
    }

    void action(String message, String buttonLabel, Runnable run) {
        action(message, List.of(new ActionChoice(buttonLabel, "Resume the task with a fresh tool budget", true, run)));
    }

    record ActionChoice(String label, String tooltip, boolean primary, Runnable run) { }

    void action(String message, List<ActionChoice> choices) {
        clearActions();
        JPanel card = new JPanel(new BorderLayout(12, 0));
        card.setBackground(Theme.CONTROL_TINT);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 3, 0, 0, Theme.ACCENT), BorderFactory.createEmptyBorder(10, 12, 10, 12)));
        JLabel label = new JLabel("<html>" + Markdown.escape(message) + "</html>");
        label.setFont(Ui.PLAIN);
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.TRAILING, 8, 0));
        buttons.setOpaque(false);
        List<JButton> made = new ArrayList<>();
        for (ActionChoice choice : choices) {
            JButton button = choice.primary() ? Ui.primaryButton(choice.label(), choice.tooltip()) : Ui.button(choice.label(), choice.tooltip());
            button.addActionListener(event -> {
                for (JButton other : made) other.setEnabled(false);
                choice.run().run();
            });
            made.add(button);
            buttons.add(button);
        }
        card.add(label, BorderLayout.CENTER);
        card.add(buttons, BorderLayout.EAST);
        actions.add(card);
        append(card);
    }

    void clearActions() {
        for (JComponent card : actions) {
            column.remove(card);
            cardCount--;
        }
        actions.clear();
        column.revalidate();
        column.repaint();
    }

    void plan(List<AgentObserver.PlanItem> items) {
        planPanel.removeAll();
        if (items.isEmpty()) {
            planPanel.setVisible(false);
            return;
        }
        int done = 0;
        for (AgentObserver.PlanItem item : items) if (item.status().equals("done")) done++;
        JLabel head = new JLabel((planOpen ? "Plan" : "Plan (collapsed)") + "   " + done + " of " + items.size() + " done");
        head.setFont(Ui.BOLD);
        head.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        head.setToolTipText(Ui.tip("Click to show or hide the plan"));
        head.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                planOpen = !planOpen;
                plan(items);
            }
        });
        planPanel.add(head);
        if (planOpen) {
            for (AgentObserver.PlanItem item : items) {
                String text = Markdown.escape(item.text());
                String html = switch (item.status()) {
                    case "done" -> "<html><span style='color:#3A9A4B'>Done</span>&nbsp;&nbsp;<s>" + text + "</s></html>";
                    case "doing" -> "<html><b style='color:#26639C'>Doing</b>&nbsp;&nbsp;<b>" + text + "</b></html>";
                    default -> "<html><span style='color:#6B6B6B'>To do</span>&nbsp;&nbsp;" + text + "</html>";
                };
                JLabel line = new JLabel(html);
                line.setFont(Ui.PLAIN);
                line.setBorder(BorderFactory.createEmptyBorder(2, 0, 0, 0));
                planPanel.add(line);
            }
        }
        planPanel.setVisible(true);
        planPanel.revalidate();
        planPanel.repaint();
    }

    void toolStarted(String id, String title, String name, String arguments) {
        ToolCard card = new ToolCard(title, name, arguments);
        tools.put(id, card);
        toolCount++;
        append(card);
    }

    void toolFinished(String id, AgentObserver.Outcome outcome, String text, long millis) {
        ToolCard card = tools.get(id);
        if (card == null) return;
        card.finish(outcome, text, millis);
        transcript.append("Tool ").append(card.title).append(" ").append(outcome.name().toLowerCase()).append(": ")
                .append(abbreviate(text, 300)).append("\n\n");
    }

    private void append(JComponent card) {
        cardCount++;
        boolean atBottom = nearBottom();
        column.add(card);
        column.revalidate();
        column.repaint();
        if (atBottom) SwingUtilities.invokeLater(() -> {
            var bar = scroll.getVerticalScrollBar();
            bar.setValue(bar.getMaximum());
        });
    }

    private boolean nearBottom() {
        var bar = scroll.getVerticalScrollBar();
        return bar.getValue() + bar.getVisibleAmount() >= bar.getMaximum() - 120;
    }

    private static JLabel caption(String text) {
        JLabel label = new JLabel(text);
        label.setFont(Ui.BOLD);
        label.setForeground(Theme.MUTED);
        label.setBorder(BorderFactory.createEmptyBorder(0, 0, 4, 0));
        return label;
    }

    private static JPanel card(Color background, boolean bordered) {
        JPanel card = new JPanel(new BorderLayout());
        card.setBackground(background);
        card.setBorder(bordered
                ? BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(Theme.BORDER), BorderFactory.createEmptyBorder(8, 12, 8, 12))
                : BorderFactory.createEmptyBorder(8, 12, 8, 12));
        return card;
    }

    static String abbreviate(String text, int max) {
        String flat = text.replaceAll("\\s+", " ").strip();
        return flat.length() <= max ? flat : flat.substring(0, max) + "...";
    }

    static String summarize(String text) {
        try {
            JsonValue root = JsonValue.parseStrict(text);
            if (!root.isObject()) return abbreviate(text, 100);
            JsonValue status = root.get("status");
            JsonValue history = root.get("history");
            if (status != null && history != null) {
                JsonValue millis = root.get("millis");
                return "HTTP " + status.raw() + ", entry " + history.raw() + (millis == null ? "" : ", " + millis.raw() + " ms");
            }
            JsonValue matched = root.get("matched");
            JsonValue returned = root.get("returned");
            if (returned != null) return returned.raw() + " returned" + (matched == null ? "" : " of " + matched.raw() + " matched");
            JsonValue created = root.get("created");
            if (created != null) {
                JsonValue verified = root.get("verified");
                return ("true".equals(created.raw()) ? "finding recorded" : "finding already present")
                        + (verified != null && "true".equals(verified.raw()) ? ", verified" : ", unverified");
            }
            JsonValue saved = root.get("saved");
            if (saved != null) return "saved " + saved.asString();
            JsonValue tasks = root.get("tasks");
            if (tasks != null && tasks.isArray()) return tasks.asArray().size() + " tasks";
            JsonValue paths = root.get("paths");
            if (paths != null) return paths.raw() + " paths";
            JsonValue task = root.get("task");
            if (task != null) return "scan task " + task.raw() + " started";
            JsonValue output = root.get("output");
            if (output != null && output.isString()) return abbreviate(output.asString(), 100);
            JsonValue error = root.get("error");
            if (error != null && error.isString()) return abbreviate(error.asString(), 100);
        } catch (RuntimeException ignored) {
        }
        return abbreviate(text, 100);
    }

    static String pretty(String json) {
        StringBuilder out = new StringBuilder(json.length() + 64);
        int depth = 0;
        boolean quoted = false;
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (quoted) {
                out.append(c);
                if (c == '\\' && i + 1 < json.length()) out.append(json.charAt(++i));
                else if (c == '"') quoted = false;
                continue;
            }
            switch (c) {
                case '"' -> {
                    quoted = true;
                    out.append(c);
                }
                case '{', '[' -> {
                    out.append(c);
                    int next = i + 1;
                    while (next < json.length() && json.charAt(next) == ' ') next++;
                    if (next < json.length() && (json.charAt(next) == '}' || json.charAt(next) == ']')) {
                        out.append(json.charAt(next));
                        i = next;
                    } else {
                        depth++;
                        out.append('\n').append("  ".repeat(depth));
                    }
                }
                case '}', ']' -> {
                    depth = Math.max(0, depth - 1);
                    out.append('\n').append("  ".repeat(depth)).append(c);
                }
                case ',' -> out.append(c).append('\n').append("  ".repeat(depth));
                case ':' -> out.append(": ");
                case ' ', '\n', '\r', '\t' -> { }
                default -> out.append(c);
            }
        }
        return out.toString();
    }

    private static final class Capped extends JScrollPane {
        private final int cap;

        Capped(JTextArea view, int cap) {
            super(view);
            this.cap = cap;
            setBorder(BorderFactory.createLineBorder(Theme.BORDER));
            getVerticalScrollBar().setUnitIncrement(16);
        }

        @Override public Dimension getPreferredSize() {
            Dimension d = super.getPreferredSize();
            return new Dimension(d.width, Math.min(d.height, cap));
        }
    }

    private static JScrollPane capped(String text, int cap) {
        return new Capped(mono(text), cap);
    }

    private static JTextArea mono(String text) {
        JTextArea area = new JTextArea(text);
        area.setEditable(false);
        area.setFont(Ui.MONO);
        area.setLineWrap(true);
        area.setWrapStyleWord(false);
        area.setBackground(Theme.SURFACE);
        area.setForeground(Theme.TEXT);
        area.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        area.setCaretPosition(0);
        return area;
    }

    private static final class Column extends JPanel implements Scrollable {
        Column() {
            super(null);
            setLayout(new Stack());
            setBackground(Theme.CONTENT);
            setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
            addComponentListener(new ComponentAdapter() {
                @Override public void componentResized(ComponentEvent e) { revalidate(); }
            });
        }

        @Override public Dimension getPreferredScrollableViewportSize() { return new Dimension(400, 300); }
        @Override public int getScrollableUnitIncrement(Rectangle r, int o, int d) { return 16; }
        @Override public int getScrollableBlockIncrement(Rectangle r, int o, int d) { return Math.max(16, r.height - 32); }
        @Override public boolean getScrollableTracksViewportWidth() { return true; }
        @Override public boolean getScrollableTracksViewportHeight() { return false; }
    }

    private static final class Stack implements LayoutManager {
        private static final int GAP = 6;

        @Override public void addLayoutComponent(String name, Component comp) { }
        @Override public void removeLayoutComponent(Component comp) { }

        @Override public Dimension preferredLayoutSize(Container parent) {
            Insets in = parent.getInsets();
            int width = parent.getWidth() > 0 ? parent.getWidth() : 640;
            int inner = Math.max(40, Math.min(CONTENT_WIDTH, width - in.left - in.right));
            int height = in.top + in.bottom;
            for (Component c : parent.getComponents()) {
                if (!c.isVisible()) continue;
                height += heightAt(c, inner) + GAP;
            }
            return new Dimension(width, height);
        }

        @Override public Dimension minimumLayoutSize(Container parent) { return new Dimension(120, 40); }

        @Override public void layoutContainer(Container parent) {
            Insets in = parent.getInsets();
            int available = Math.max(40, parent.getWidth() - in.left - in.right);
            int inner = Math.min(CONTENT_WIDTH, available);
            int x = in.left + (available - inner) / 2;
            int y = in.top;
            for (Component c : parent.getComponents()) {
                if (!c.isVisible()) continue;
                int h = heightAt(c, inner);
                c.setBounds(x, y, inner, h);
                c.validate();
                y += h + GAP;
            }
        }

        private static int heightAt(Component c, int width) {
            c.setBounds(0, 0, width, 10);
            c.validate();
            return Math.max(10, c.getPreferredSize().height);
        }
    }

    private static final class ToolCard extends JPanel {
        private final JLabel state = new JLabel("Running");
        private final JLabel summary = new JLabel();
        private final JPanel details = new JPanel(new BorderLayout(0, 4));
        private final JLabel toggle = new JLabel("Details");
        private final String title;
        private final String arguments;
        private boolean open;

        ToolCard(String title, String name, String arguments) {
            super(new BorderLayout());
            this.title = title;
            this.arguments = arguments;
            setBackground(Theme.CARD);
            setBorder(BorderFactory.createLineBorder(Theme.BORDER));
            JPanel header = new JPanel(new BorderLayout(8, 0));
            header.setOpaque(false);
            header.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10));
            state.setFont(Ui.BOLD);
            state.setForeground(Theme.CONTROL);
            JLabel label = new JLabel(title);
            label.setFont(Ui.BOLD);
            summary.setFont(Ui.PLAIN);
            summary.setForeground(Theme.MUTED);
            summary.setText(abbreviate(arguments, 110));
            JPanel left = new JPanel(new FlowLayout(FlowLayout.LEADING, 8, 0));
            left.setOpaque(false);
            left.add(state);
            left.add(label);
            header.add(left, BorderLayout.WEST);
            header.add(summary, BorderLayout.CENTER);
            toggle.setFont(Ui.PLAIN);
            toggle.setForeground(Theme.CONTROL);
            header.add(toggle, BorderLayout.EAST);
            header.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
            header.addMouseListener(new MouseAdapter() {
                @Override public void mouseClicked(MouseEvent e) { toggle(); }
            });
            add(header, BorderLayout.NORTH);
            details.setOpaque(false);
            details.setBorder(BorderFactory.createEmptyBorder(0, 10, 8, 10));
            details.setVisible(false);
            add(details, BorderLayout.CENTER);
            details.add(capped("Arguments\n" + pretty(arguments), 150), BorderLayout.NORTH);
            getAccessibleContext().setAccessibleName("Tool call " + name);
        }

        private void toggle() {
            open = !open;
            details.setVisible(open);
            toggle.setText(open ? "Hide" : "Details");
            relayout();
        }

        private void relayout() {
            revalidate();
            Container parent = getParent();
            if (parent != null) parent.revalidate();
        }

        void finish(AgentObserver.Outcome outcome, String text, long millis) {
            switch (outcome) {
                case OK -> {
                    state.setText("Done");
                    state.setForeground(Theme.OK);
                    summary.setText(abbreviate(arguments, 70) + "   ->   " + summarize(text));
                }
                case DENIED -> {
                    state.setText("Denied");
                    state.setForeground(Ui.SEV_MEDIUM);
                    summary.setText(abbreviate(text, 110));
                }
                case FAILED -> {
                    state.setText("Failed");
                    state.setForeground(Ui.ERROR_RED);
                    summary.setText(abbreviate(text, 110));
                }
            }
            String body = outcome == AgentObserver.Outcome.OK ? pretty(text) : text;
            String shown = body.length() > RESULT_DISPLAY_CHARS ? body.substring(0, RESULT_DISPLAY_CHARS) + "\n... clipped" : body;
            details.add(capped("Result (" + millis + " ms)\n" + shown, 260), BorderLayout.CENTER);
            relayout();
        }
    }
}
