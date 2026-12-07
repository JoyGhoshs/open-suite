package opensuite.nuclei;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Small YAML reader covering what Nuclei templates use: indented mappings and
 * sequences, quoted and plain scalars, flow collections and block scalars.
 * Anchors, aliases, merge keys and explicit tags are not supported; a template
 * that needs them fails to parse and is reported as such.
 */
final class Yaml {

    static final class YamlException extends RuntimeException {
        YamlException(String message) { super(message); }
    }

    private Yaml() {}

    static Object parse(String text) {
        return new Reader(text).readDocument();
    }

    private record Line(int indent, String text, int number) {}

    private static final class Reader {
        private final List<Line> lines = new ArrayList<>();
        private int cursor;
        private int depth;

        Reader(String source) {
            String[] raw = source.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1);
            for (int n = 0; n < raw.length; n++) {
                String line = raw[n];
                if (n == 0 && !line.isEmpty() && line.charAt(0) == '\uFEFF') line = line.substring(1);
                int indent = 0;
                while (indent < line.length() && line.charAt(indent) == ' ') indent++;
                if (indent < line.length() && line.charAt(indent) == '\t') {
                    throw new YamlException("line " + (n + 1) + ": tab indentation");
                }
                lines.add(new Line(indent, line.substring(indent), n + 1));
            }
        }

        Object readDocument() {
            skipIgnorable();
            if (cursor >= lines.size()) return null;
            return readBlock(lines.get(cursor).indent());
        }

        private Object readBlock(int indent) {
            skipIgnorable();
            if (cursor >= lines.size()) return null;
            Line line = lines.get(cursor);
            if (line.indent() < indent) return null;
            if (depth >= 48) throw error(line, "template nesting exceeds the limit");
            depth++;
            try {
                return isSequenceItem(line.text()) ? readSequence(line.indent()) : readMapping(line.indent());
            } finally {
                depth--;
            }
        }

        private Map<String, Object> readMapping(int indent) {
            Map<String, Object> map = new LinkedHashMap<>();
            while (cursor < lines.size()) {
                Line line = lines.get(cursor);
                if (line.text().isBlank() || line.text().startsWith("#")) { cursor++; continue; }
                if (line.indent() < indent) break;
                if (line.indent() > indent) throw error(line, "unexpected indentation");
                if (isSequenceItem(line.text())) break;
                int colon = keyColon(line.text());
                if (colon < 0) throw error(line, "expected a mapping entry");
                String key = unquote(line.text().substring(0, colon).trim());
                if (key.isEmpty()) throw error(line, "empty key");
                cursor++;
                map.put(key, valueAfter(indent, line.text().substring(colon + 1), line));
            }
            return map;
        }

        private List<Object> readSequence(int indent) {
            List<Object> list = new ArrayList<>();
            while (cursor < lines.size()) {
                Line line = lines.get(cursor);
                if (line.text().isBlank() || line.text().startsWith("#")) { cursor++; continue; }
                if (line.indent() != indent || !isSequenceItem(line.text())) break;
                int start = 1;
                while (start < line.text().length() && line.text().charAt(start) == ' ') start++;
                String content = line.text().substring(start);
                if (content.isBlank()) {
                    cursor++;
                    list.add(nextNode(indent));
                } else if (keyColon(content) >= 0 && !content.startsWith("[")) {
                    int contentIndent = line.indent() + start;
                    lines.set(cursor, new Line(contentIndent, content, line.number()));
                    list.add(readBlock(contentIndent));
                } else {
                    cursor++;
                    list.add(scalar(stripComment(content).trim(), line));
                }
            }
            return list;
        }

        private Object nextNode(int parentIndent) {
            skipBlankAndComments();
            if (cursor >= lines.size()) return "";
            Line next = lines.get(cursor);
            return next.indent() > parentIndent ? readBlock(next.indent()) : "";
        }

        private Object valueAfter(int indent, String rest, Line line) {
            String value = stripComment(rest).trim();
            if (value.isEmpty()) {
                skipBlankAndComments();
                if (cursor >= lines.size()) return "";
                Line next = lines.get(cursor);
                if (next.indent() > indent) return readBlock(next.indent());
                if (next.indent() == indent && isSequenceItem(next.text())) return readSequence(indent);
                return "";
            }
            if (isBlockHeader(value)) return readBlockScalar(indent, value);
            return scalar(value, line);
        }

        private String readBlockScalar(int parentIndent, String header) {
            boolean folded = header.charAt(0) == '>';
            char chomp = ' ';
            for (int i = 1; i < header.length(); i++) {
                char c = header.charAt(i);
                if (c == '-' || c == '+') chomp = c;
            }
            List<String> body = new ArrayList<>();
            int blockIndent = -1;
            while (cursor < lines.size()) {
                Line line = lines.get(cursor);
                if (line.text().isBlank()) {
                    body.add("");
                    cursor++;
                    continue;
                }
                if (line.indent() <= parentIndent) break;
                if (blockIndent < 0) blockIndent = line.indent();
                if (line.indent() < blockIndent) break;
                int offset = blockIndent - line.indent();
                body.add(offset <= line.text().length() ? line.text().substring(offset) : "");
                cursor++;
            }
            while (!body.isEmpty() && body.get(body.size() - 1).isEmpty() && chomp != '+') {
                body.remove(body.size() - 1);
            }
            String text = folded ? fold(body) : String.join("\n", body);
            if (chomp == '-') return text;
            return text.isEmpty() ? "" : text + "\n";
        }

        private static String fold(List<String> body) {
            StringBuilder out = new StringBuilder();
            boolean afterBlank = true;
            for (String line : body) {
                if (line.isEmpty()) {
                    out.append('\n');
                    afterBlank = true;
                    continue;
                }
                if (!afterBlank) out.append(' ');
                out.append(line);
                afterBlank = false;
            }
            return out.toString();
        }

        private Object scalar(String value, Line line) {
            String v = value.isEmpty() ? "" : value.trim();
            if (v.isEmpty()) return "";
            if (v.startsWith("[") && v.endsWith("]")) return flowSequence(v.substring(1, v.length() - 1), line);
            if (v.startsWith("{") && v.endsWith("}")) return flowMapping(v.substring(1, v.length() - 1), line);
            return plain(v, line);
        }

        private List<Object> flowSequence(String text, Line line) {
            List<Object> list = new ArrayList<>();
            for (String part : splitTopLevel(text, line)) {
                String item = part.trim();
                if (!item.isEmpty()) list.add(plain(stripComment(item).trim(), line));
            }
            return list;
        }

        private Map<String, Object> flowMapping(String text, Line line) {
            Map<String, Object> map = new LinkedHashMap<>();
            for (String part : splitTopLevel(text, line)) {
                String item = part.trim();
                if (item.isEmpty()) continue;
                int colon = keyColon(item);
                if (colon < 0) throw error(line, "expected a mapping entry");
                map.put(unquote(item.substring(0, colon).trim()), plain(item.substring(colon + 1).trim(), line));
            }
            return map;
        }

        private Object plain(String value, Line line) {
            String v = value.trim();
            if (v.isEmpty()) return "";
            if (v.length() >= 2 && v.charAt(0) == '\'' && v.charAt(v.length() - 1) == '\'') {
                return v.substring(1, v.length() - 1).replace("''", "'");
            }
            if (v.length() >= 2 && v.charAt(0) == '"' && v.charAt(v.length() - 1) == '"') {
                return unescapeDouble(v.substring(1, v.length() - 1), line);
            }
            return switch (v) {
                case "true", "True", "TRUE" -> Boolean.TRUE;
                case "false", "False", "FALSE" -> Boolean.FALSE;
                case "null", "Null", "NULL", "~" -> null;
                default -> v;
            };
        }

        private String unescapeDouble(String s, Line line) {
            StringBuilder out = new StringBuilder(s.length());
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c != '\\' || i == s.length() - 1) { out.append(c); continue; }
                char e = s.charAt(++i);
                switch (e) {
                    case 'n' -> out.append('\n');
                    case 't' -> out.append('\t');
                    case 'r' -> out.append('\r');
                    case '0' -> out.append('\0');
                    case '"' -> out.append('"');
                    case '\\' -> out.append('\\');
                    case '/' -> out.append('/');
                    case 'u' -> {
                        if (i + 4 >= s.length()) throw error(line, "truncated unicode escape");
                        out.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
                        i += 4;
                    }
                    default -> out.append(e);
                }
            }
            return out.toString();
        }

        private List<String> splitTopLevel(String text, Line line) {
            List<String> parts = new ArrayList<>();
            int depth = 0;
            char quote = 0;
            int start = 0;
            for (int i = 0; i < text.length(); i++) {
                char c = text.charAt(i);
                if (quote != 0) {
                    if (c == quote) quote = 0;
                    continue;
                }
                if (c == '\'' || c == '"') { quote = c; continue; }
                if (c == '[' || c == '{') depth++;
                else if (c == ']' || c == '}') depth--;
                else if (c == ',' && depth == 0) {
                    parts.add(text.substring(start, i));
                    start = i + 1;
                }
                if (depth < 0) throw error(line, "unbalanced flow collection");
            }
            if (depth != 0) throw error(line, "unbalanced flow collection");
            parts.add(text.substring(start));
            return parts;
        }

        private void skipBlankAndComments() {
            while (cursor < lines.size()) {
                String text = lines.get(cursor).text();
                if (!text.isBlank() && !text.startsWith("#")) return;
                cursor++;
            }
        }

        private void skipIgnorable() {
            while (cursor < lines.size()) {
                String t = lines.get(cursor).text().trim();
                if (t.isEmpty() || t.startsWith("#") || t.equals("---") || t.equals("...")) cursor++;
                else break;
            }
        }

        private YamlException error(Line line, String message) {
            return new YamlException("line " + line.number() + ": " + message);
        }
    }

    private static boolean isSequenceItem(String text) {
        return text.equals("-") || text.startsWith("- ");
    }

    private static boolean isBlockHeader(String value) {
        if (value.isEmpty() || (value.charAt(0) != '|' && value.charAt(0) != '>')) return false;
        for (int i = 1; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c != '-' && c != '+' && !Character.isDigit(c)) return false;
        }
        return true;
    }

    /** Index of the ':' that separates a mapping key from its value, or -1. */
    private static int keyColon(String text) {
        char quote = 0;
        int depth = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                if (c == quote) quote = 0;
                continue;
            }
            if (c == '\'' || c == '"') { quote = c; continue; }
            if (c == '[' || c == '{') depth++;
            else if (c == ']' || c == '}') depth--;
            else if (c == ':' && depth == 0 && (i + 1 == text.length() || text.charAt(i + 1) == ' ')) return i;
        }
        return -1;
    }

    private static String stripComment(String text) {
        char quote = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                if (c == quote) quote = 0;
                continue;
            }
            if (c == '\'' || c == '"') { quote = c; continue; }
            if (c == '#' && (i == 0 || Character.isWhitespace(text.charAt(i - 1)))) return text.substring(0, i);
        }
        return text;
    }

    private static String unquote(String text) {
        if (text.length() >= 2 && text.charAt(0) == '\'' && text.charAt(text.length() - 1) == '\'') {
            return text.substring(1, text.length() - 1).replace("''", "'");
        }
        if (text.length() >= 2 && text.charAt(0) == '"' && text.charAt(text.length() - 1) == '"') {
            return text.substring(1, text.length() - 1).replace("\\\"", "\"").replace("\\\\", "\\");
        }
        return text;
    }
}
