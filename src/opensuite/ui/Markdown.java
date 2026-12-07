package opensuite.ui;

import javax.swing.JEditorPane;
import javax.swing.JOptionPane;
import javax.swing.event.HyperlinkEvent;
import javax.swing.text.html.HTMLEditorKit;
import javax.swing.text.html.StyleSheet;
import java.awt.Color;
import java.awt.Container;
import java.awt.Desktop;
import java.awt.Dimension;
import java.net.URI;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class Markdown {
    private static final Pattern HEADING = Pattern.compile("^\\s{0,3}(#{1,6})\\s+(.*?)\\s*#*\\s*$");
    private static final Pattern RULE = Pattern.compile("^\\s{0,3}([-*_])(\\s*\\1){2,}\\s*$");
    private static final Pattern ITEM = Pattern.compile("^(\\s*)([-*+]|\\d{1,3}[.)])\\s+(.*)$");
    private static final Pattern QUOTE = Pattern.compile("^\\s{0,3}>\\s?(.*)$");
    private static final Pattern SEPARATOR = Pattern.compile("^\\s*\\|?\\s*:?-{2,}:?\\s*(\\|\\s*:?-{2,}:?\\s*)*\\|?\\s*$");
    private static final Pattern CODE = Pattern.compile("`([^`\\n]+)`");
    private static final Pattern LINK = Pattern.compile("\\[([^\\]\\n]+)]\\((https?://[^\\s)]+)\\)");
    private static final Pattern BOLD = Pattern.compile("\\*\\*(.+?)\\*\\*|__(.+?)__");
    private static final Pattern ITALIC = Pattern.compile("(?<![*\\w])\\*([^*\\n]+)\\*(?![*\\w])|(?<![\\w_])_([^_\\n]+)_(?![\\w_])");

    private Markdown() { }

    static final class Pane extends JEditorPane {
        Pane() {
            HTMLEditorKit kit = new HTMLEditorKit();
            kit.setStyleSheet(styles());
            setEditorKit(kit);
            setEditable(false);
            setOpaque(false);
            setBorder(null);
            putClientProperty(JEditorPane.HONOR_DISPLAY_PROPERTIES, Boolean.TRUE);
            setFont(Ui.PLAIN);
            setForeground(Theme.TEXT);
            addHyperlinkListener(event -> {
                if (event.getEventType() != HyperlinkEvent.EventType.ACTIVATED || event.getURL() == null) return;
                String url = event.getURL().toString();
                if (JOptionPane.showConfirmDialog(this, "Open this link in your browser?\n" + url, "Open link",
                        JOptionPane.OK_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE) != JOptionPane.OK_OPTION) return;
                try {
                    if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                        Desktop.getDesktop().browse(URI.create(url));
                    }
                } catch (Exception ignored) {
                }
            });
        }

        @Override public Dimension getPreferredSize() {
            Container parent = getParent();
            if (parent != null && parent.getWidth() > 0) {
                int width = parent.getWidth() - parent.getInsets().left - parent.getInsets().right;
                if (width > 20) {
                    setSize(width, Short.MAX_VALUE);
                    return new Dimension(width, super.getPreferredSize().height);
                }
            }
            return super.getPreferredSize();
        }

        @Override public boolean getScrollableTracksViewportWidth() { return true; }
    }

    static void render(Pane pane, String markdown) {
        pane.setText(page(toHtml(markdown)));
        pane.setCaretPosition(0);
    }

    static void renderPlain(Pane pane, String text) {
        pane.setText(page("<p>" + escape(text).replace("\n", "<br>") + "</p>"));
        pane.setCaretPosition(0);
    }

    private static String page(String body) {
        return "<html><body>" + body + "</body></html>";
    }

    private static StyleSheet styles() {
        StyleSheet sheet = new StyleSheet();
        String family = Ui.PLAIN.getFamily();
        int size = Ui.PLAIN.getSize();
        String text = hex(Theme.TEXT);
        String mono = Ui.MONO.getFamily();
        sheet.addRule("body { font-family: " + family + "; font-size: " + size + "pt; color: " + text + "; margin: 0; }");
        sheet.addRule("p { margin-top: 0; margin-bottom: 6; }");
        sheet.addRule("h2 { font-size: " + (size + 4) + "pt; margin-top: 8; margin-bottom: 4; font-weight: bold; color: " + hex(Theme.TAB_TEXT_ON) + "; }");
        sheet.addRule("h3 { font-size: " + (size + 2) + "pt; margin-top: 8; margin-bottom: 4; font-weight: bold; color: " + hex(Theme.TAB_TEXT_ON) + "; }");
        sheet.addRule("h4 { font-size: " + (size + 1) + "pt; margin-top: 6; margin-bottom: 3; color: " + hex(Theme.TAB_TEXT_ON) + "; }");
        sheet.addRule("h5 { font-size: " + size + "pt; margin-top: 6; margin-bottom: 3; }");
        sheet.addRule("ul { margin-top: 0; margin-bottom: 6; margin-left: 18; }");
        sheet.addRule("ol { margin-top: 0; margin-bottom: 6; margin-left: 22; }");
        sheet.addRule("li { margin-top: 1; margin-bottom: 1; }");
        sheet.addRule("code { font-family: " + mono + "; background-color: " + hex(Theme.SURFACE_2) + "; }");
        sheet.addRule("pre { font-family: " + mono + "; font-size: " + Ui.MONO.getSize() + "pt; background-color: " + hex(Theme.SURFACE)
                + "; margin-top: 2; margin-bottom: 8; }");
        sheet.addRule("th { font-weight: bold; background-color: " + hex(Theme.SURFACE) + "; }");
        sheet.addRule("td { padding: 3; }");
        sheet.addRule("blockquote { margin-left: 12; margin-top: 0; margin-bottom: 6; color: " + hex(Theme.MUTED) + "; }");
        sheet.addRule("a { color: " + hex(Theme.CONTROL) + "; }");
        return sheet;
    }

    private static String hex(Color color) {
        return String.format("#%02x%02x%02x", color.getRed(), color.getGreen(), color.getBlue());
    }

    static String escape(String text) {
        StringBuilder out = new StringBuilder(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }

    static String toHtml(String markdown) {
        String[] lines = markdown.replace("\r\n", "\n").replace('\r', '\n').replace("\t", "    ").split("\n", -1);
        StringBuilder html = new StringBuilder();
        int i = 0;
        while (i < lines.length) {
            String line = lines[i];
            if (line.strip().startsWith("```")) {
                StringBuilder code = new StringBuilder();
                i++;
                while (i < lines.length && !lines[i].strip().startsWith("```")) {
                    if (code.length() > 0) code.append('\n');
                    code.append(lines[i]);
                    i++;
                }
                i++;
                html.append("<pre>").append(escape(code.toString()).replace("\n", "<br>").replace("  ", "&nbsp; ")).append("</pre>");
                continue;
            }
            if (line.isBlank()) {
                i++;
                continue;
            }
            Matcher heading = HEADING.matcher(line);
            if (heading.matches()) {
                int level = Math.min(heading.group(1).length() + 1, 5);
                html.append("<h").append(level).append('>').append(inline(heading.group(2))).append("</h").append(level).append('>');
                i++;
                continue;
            }
            if (RULE.matcher(line).matches()) {
                html.append("<hr>");
                i++;
                continue;
            }
            if (line.indexOf('|') >= 0 && i + 1 < lines.length && SEPARATOR.matcher(lines[i + 1]).matches()) {
                i = table(lines, i, html);
                continue;
            }
            if (QUOTE.matcher(line).matches()) {
                StringBuilder quote = new StringBuilder();
                while (i < lines.length) {
                    Matcher m = QUOTE.matcher(lines[i]);
                    if (!m.matches()) break;
                    quote.append(quote.length() > 0 ? " " : "").append(m.group(1));
                    i++;
                }
                html.append("<blockquote>").append(inline(quote.toString())).append("</blockquote>");
                continue;
            }
            if (ITEM.matcher(line).matches()) {
                i = list(lines, i, html);
                continue;
            }
            StringBuilder paragraph = new StringBuilder();
            while (i < lines.length && !lines[i].isBlank() && !startsBlock(lines, i)) {
                if (paragraph.length() > 0) paragraph.append(lines[i - 1].endsWith("  ") ? "\n" : " ");
                paragraph.append(lines[i].strip());
                i++;
            }
            if (paragraph.length() == 0) {
                paragraph.append(lines[i].strip());
                i++;
            }
            html.append("<p>").append(inline(paragraph.toString()).replace("\n", "<br>")).append("</p>");
        }
        return html.toString();
    }

    private static boolean startsBlock(String[] lines, int i) {
        String line = lines[i];
        if (line.strip().startsWith("```") || HEADING.matcher(line).matches() || RULE.matcher(line).matches()
                || QUOTE.matcher(line).matches() || ITEM.matcher(line).matches()) return true;
        return line.indexOf('|') >= 0 && i + 1 < lines.length && SEPARATOR.matcher(lines[i + 1]).matches();
    }

    private static int table(String[] lines, int start, StringBuilder html) {
        List<String> header = cells(lines[start]);
        html.append("<table border=\"1\" cellpadding=\"4\" cellspacing=\"0\" width=\"100%\"><tr>");
        for (String cell : header) html.append("<th align=\"left\">").append(inline(cell)).append("</th>");
        html.append("</tr>");
        int i = start + 2;
        while (i < lines.length && !lines[i].isBlank() && lines[i].indexOf('|') >= 0) {
            List<String> row = cells(lines[i]);
            html.append("<tr>");
            for (int c = 0; c < header.size(); c++) {
                html.append("<td valign=\"top\">").append(inline(c < row.size() ? row.get(c) : "")).append("</td>");
            }
            html.append("</tr>");
            i++;
        }
        html.append("</table><p></p>");
        return i;
    }

    private static List<String> cells(String line) {
        String text = line.strip();
        if (text.startsWith("|")) text = text.substring(1);
        if (text.endsWith("|")) text = text.substring(0, text.length() - 1);
        List<String> out = new ArrayList<>();
        for (String cell : text.split("(?<!\\\\)\\|", -1)) out.add(cell.strip().replace("\\|", "|"));
        return out;
    }

    private record Level(int indent, String tag) { }

    private static int list(String[] lines, int start, StringBuilder html) {
        Deque<Level> stack = new ArrayDeque<>();
        int i = start;
        StringBuilder pending = null;
        while (i < lines.length) {
            Matcher item = ITEM.matcher(lines[i]);
            if (!item.matches()) {
                if (pending != null && !lines[i].isBlank() && lines[i].startsWith("  ") && !startsBlock(lines, i)) {
                    pending.append(' ').append(lines[i].strip());
                    i++;
                    continue;
                }
                break;
            }
            if (pending != null) {
                html.append(inline(pending.toString()));
                pending = null;
            }
            int indent = item.group(1).length();
            String tag = Character.isDigit(item.group(2).charAt(0)) ? "ol" : "ul";
            while (!stack.isEmpty() && indent < stack.peek().indent()) {
                html.append("</li></").append(stack.pop().tag()).append('>');
            }
            if (stack.isEmpty() || indent > stack.peek().indent()) {
                html.append('<').append(tag).append('>');
                stack.push(new Level(indent, tag));
            } else {
                html.append("</li>");
                if (!stack.peek().tag().equals(tag)) {
                    html.append("</").append(stack.pop().tag()).append("><").append(tag).append('>');
                    stack.push(new Level(indent, tag));
                }
            }
            html.append("<li>");
            pending = new StringBuilder(item.group(3));
            i++;
        }
        if (pending != null) html.append(inline(pending.toString()));
        while (!stack.isEmpty()) html.append("</li></").append(stack.pop().tag()).append('>');
        return i;
    }

    static String inline(String text) {
        List<String> codes = new ArrayList<>();
        Matcher code = CODE.matcher(text);
        StringBuilder staged = new StringBuilder();
        while (code.find()) {
            codes.add("<code>" + escape(code.group(1)) + "</code>");
            code.appendReplacement(staged, Matcher.quoteReplacement("\u0001" + (codes.size() - 1) + "\u0002"));
        }
        code.appendTail(staged);
        String out = escape(staged.toString());
        out = LINK.matcher(out).replaceAll(match -> "<a href=\"" + match.group(2) + "\">" + match.group(1) + "</a>");
        out = BOLD.matcher(out).replaceAll(match -> "<b>" + (match.group(1) != null ? match.group(1) : match.group(2)) + "</b>");
        out = ITALIC.matcher(out).replaceAll(match -> "<i>" + (match.group(1) != null ? match.group(1) : match.group(2)) + "</i>");
        for (int n = 0; n < codes.size(); n++) out = out.replace("\u0001" + n + "\u0002", codes.get(n));
        return out;
    }
}
