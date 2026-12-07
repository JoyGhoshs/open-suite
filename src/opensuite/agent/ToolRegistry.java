package opensuite.agent;

import opensuite.core.Issue;
import opensuite.core.SuiteContext;
import opensuite.core.ToolSet;
import opensuite.core.TriageSummary;
import opensuite.spider.Cdp.JsonValue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

public final class ToolRegistry implements ToolSet {
    private static final int MAX_FINDINGS = 200;
    private static final int MAX_RESULT_CHARS = 24_000;
    private static final int MAX_FIELD_CHARS = 2_000;
    private static final int MAX_FILE_BYTES = 2 * 1024 * 1024;
    private static final String NO_ARGUMENTS =
            "{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false}";

    private final SuiteContext context;
    private final Path workspace;
    private final List<AgentTool> tools;
    private final Map<String, AgentTool> byName = new LinkedHashMap<>();

    private ToolRegistry(SuiteContext context, Path workspace, List<AgentTool> tools) {
        this.context = context;
        this.workspace = workspace.toAbsolutePath().normalize();
        this.tools = List.copyOf(tools);
        for (AgentTool tool : this.tools) byName.put(tool.name(), tool);
    }

    public static ToolRegistry localDefensive(SuiteContext context, Path workspace) {
        ToolRegistry registry = new ToolRegistry(context, workspace, List.of(
                summaryTool(context),
                listFindingsTool(context),
                findingDetailTool(context),
                searchFindingsTool(context),
                hostsTool(context),
                listWorkspaceTool(workspace),
                saveSnapshotTool(context, workspace),
                compareSnapshotTool(context, workspace),
                writeReportTool(context, workspace)));
        return registry;
    }

    public static ToolRegistry full(SuiteContext context, Path workspace, Attachments attachments) {
        List<AgentTool> all = new ArrayList<>(localDefensive(context, workspace).tools());
        all.addAll(TargetTools.create(context, attachments));
        all.addAll(CommandTools.create(context, workspace));
        return new ToolRegistry(context, workspace, all);
    }

    public String describeScope() { return TargetTools.describeScope(context); }

    public List<AgentTool> tools() { return tools; }

    public AgentTool find(String name) { return byName.get(name); }

    @Override public String listJson() {
        StringBuilder json = new StringBuilder("{\"tools\":[");
        for (int i = 0; i < tools.size(); i++) {
            if (i > 0) json.append(',');
            json.append(tools.get(i).mcpJson());
        }
        return json.append("]}").toString();
    }

    @Override public String call(String name, JsonValue arguments) throws Exception {
        AgentTool tool = byName.get(name);
        if (tool == null) throw new UnknownTool();
        JsonValue args = ToolArgs.object(arguments);
        String result = tool.executor().run(args);
        return bounded(result == null ? "" : result);
    }

    // ---- tools -------------------------------------------------------------

    private static AgentTool summaryTool(SuiteContext context) {
        return new AgentTool("get_triage_summary", "Finding counts",
                "Counts of findings in the loaded project by severity. Takes no arguments.",
                AgentTool.Effect.READ, NO_ARGUMENTS, args -> {
                    ToolArgs.noUnknown(args, Set.of());
                    return TriageSummary.fromIssues(context.issues()).json();
                });
    }

    private static AgentTool listFindingsTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"severity\":{\"type\":\"string\",\"enum\":[\"high\",\"medium\",\"low\",\"information\"]},"
                + "\"confidence\":{\"type\":\"string\",\"enum\":[\"certain\",\"firm\",\"tentative\"]},"
                + "\"includeFalsePositives\":{\"type\":\"boolean\"},"
                + "\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":" + MAX_FINDINGS + "}},"
                + "\"additionalProperties\":false}";
        return new AgentTool("list_findings", "List findings",
                "Lists findings, most serious first, with an id that stays valid until the findings change.",
                AgentTool.Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("severity", "confidence", "includeFalsePositives", "limit"));
                    Issue.Severity severity = severity(ToolArgs.text(args, "severity", 16, false));
                    Issue.Confidence confidence = confidence(ToolArgs.text(args, "confidence", 16, false));
                    boolean includeFalsePositives = ToolArgs.bool(args, "includeFalsePositives", false);
                    int limit = ToolArgs.integer(args, "limit", 50, 1, MAX_FINDINGS);
                    List<Issue> all = sorted(context);
                    StringBuilder findings = new StringBuilder();
                    int matched = 0;
                    int returned = 0;
                    for (int id = 0; id < all.size(); id++) {
                        Issue issue = all.get(id);
                        if (!includeFalsePositives && issue.falsePositive()) continue;
                        if (severity != null && issue.severity() != severity) continue;
                        if (confidence != null && issue.confidence() != confidence) continue;
                        matched++;
                        if (returned == limit) continue;
                        if (returned > 0) findings.append(',');
                        findings.append(compact(issue, id));
                        returned++;
                    }
                    return "{\"total\":" + all.size() + ",\"matched\":" + matched
                            + ",\"returned\":" + returned + ",\"findings\":[" + findings + "]}";
                });
    }

    private static AgentTool findingDetailTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"id\":{\"type\":\"integer\",\"minimum\":0}},"
                + "\"required\":[\"id\"],\"additionalProperties\":false}";
        return new AgentTool("finding_detail", "Finding detail",
                "Returns the advisory for one finding id from list_findings or search_findings.",
                AgentTool.Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("id"));
                    int id = ToolArgs.integer(args, "id", -1, 0, Integer.MAX_VALUE);
                    List<Issue> all = sorted(context);
                    if (id < 0 || id >= all.size()) throw new IllegalArgumentException("No finding has that id.");
                    Issue issue = all.get(id);
                    StringBuilder locations = new StringBuilder();
                    for (String location : issue.locations()) {
                        if (locations.length() > 0) locations.append(',');
                        locations.append(AgentHttp.quote(location));
                    }
                    StringBuilder foundBy = new StringBuilder();
                    for (String source : issue.foundBy()) {
                        if (foundBy.length() > 0) foundBy.append(',');
                        foundBy.append(AgentHttp.quote(source));
                    }
                    StringBuilder tags = new StringBuilder();
                    for (String tag : issue.tags()) {
                        if (tags.length() > 0) tags.append(',');
                        tags.append(AgentHttp.quote(tag));
                    }
                    return "{\"id\":" + id + ",\"title\":" + AgentHttp.quote(issue.title())
                            + ",\"severity\":" + AgentHttp.quote(issue.severity().label())
                            + ",\"confidence\":" + AgentHttp.quote(issue.confidence().label())
                            + ",\"host\":" + AgentHttp.quote(issue.host())
                            + ",\"path\":" + AgentHttp.quote(issue.path())
                            + optional("parameter", issue.param())
                            + ",\"falsePositive\":" + issue.falsePositive()
                            + ",\"cwe\":" + issue.cwe() + ",\"wasc\":" + issue.wasc()
                            + ",\"tags\":[" + tags + "]"
                            + ",\"detail\":" + AgentHttp.quote(clip(issue.detail()))
                            + ",\"remediation\":" + AgentHttp.quote(clip(issue.remediation()))
                            + ",\"evidence\":" + AgentHttp.quote(clip(issue.evidence()))
                            + ",\"references\":" + AgentHttp.quote(clip(issue.references()))
                            + ",\"comment\":" + AgentHttp.quote(clip(issue.comment()))
                            + ",\"locations\":[" + locations + "]"
                            + ",\"foundBy\":[" + foundBy + "]}";
                });
    }

    private static AgentTool searchFindingsTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"query\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":200},"
                + "\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":" + MAX_FINDINGS + "}},"
                + "\"required\":[\"query\"],\"additionalProperties\":false}";
        return new AgentTool("search_findings", "Search findings",
                "Finds findings whose title, path, parameter, evidence, detail, or tags contain the query.",
                AgentTool.Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("query", "limit"));
                    String query = ToolArgs.text(args, "query", 200, true);
                    if (query.isBlank()) throw new IllegalArgumentException("Give a non-empty query.");
                    int limit = ToolArgs.integer(args, "limit", 50, 1, MAX_FINDINGS);
                    String needle = query.toLowerCase(Locale.ROOT);
                    List<Issue> all = sorted(context);
                    StringBuilder findings = new StringBuilder();
                    int matched = 0;
                    int returned = 0;
                    for (int id = 0; id < all.size(); id++) {
                        Issue issue = all.get(id);
                        if (!matches(issue, needle)) continue;
                        matched++;
                        if (returned == limit) continue;
                        if (returned > 0) findings.append(',');
                        findings.append(compact(issue, id));
                        returned++;
                    }
                    return "{\"query\":" + AgentHttp.quote(query) + ",\"matched\":" + matched
                            + ",\"returned\":" + returned + ",\"findings\":[" + findings + "]}";
                });
    }

    private static AgentTool hostsTool(SuiteContext context) {
        return new AgentTool("list_hosts", "List hosts",
                "Lists the hosts already present in the project's findings with per-severity counts. Takes no arguments.",
                AgentTool.Effect.READ, NO_ARGUMENTS, args -> {
                    ToolArgs.noUnknown(args, Set.of());
                    Map<String, int[]> counts = new java.util.TreeMap<>();
                    for (Issue issue : context.issues()) {
                        int[] row = counts.computeIfAbsent(issue.host(), key -> new int[4]);
                        row[issue.severity().ordinal()]++;
                    }
                    StringBuilder hosts = new StringBuilder();
                    for (Map.Entry<String, int[]> entry : counts.entrySet()) {
                        if (hosts.length() > 0) hosts.append(',');
                        int[] row = entry.getValue();
                        hosts.append("{\"host\":").append(AgentHttp.quote(entry.getKey()))
                                .append(",\"high\":").append(row[0])
                                .append(",\"medium\":").append(row[1])
                                .append(",\"low\":").append(row[2])
                                .append(",\"information\":").append(row[3]).append('}');
                    }
                    return "{\"hosts\":[" + hosts + "]}";
                });
    }

    private static AgentTool listWorkspaceTool(Path workspace) {
        return new AgentTool("list_workspace", "List agent files",
                "Lists the reports and snapshots this agent has written. Takes no arguments.",
                AgentTool.Effect.READ, NO_ARGUMENTS, args -> {
                    ToolArgs.noUnknown(args, Set.of());
                    return "{\"snapshots\":" + listing(workspace, "snapshots")
                            + ",\"reports\":" + listing(workspace, "reports") + "}";
                });
    }

    private static AgentTool saveSnapshotTool(SuiteContext context, Path workspace) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"name\":{\"type\":\"string\",\"maxLength\":64}},"
                + "\"additionalProperties\":false}";
        return new AgentTool("save_findings_snapshot", "Save findings snapshot",
                "Writes the current findings to a JSON snapshot in the agent workspace for a later comparison.",
                AgentTool.Effect.WRITE, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("name"));
                    String name = ToolArgs.text(args, "name", 64, false);
                    if (name.isBlank()) name = "snapshot-" + Instant.now().toEpochMilli();
                    Path file = file(workspace, "snapshots", name, ".json");
                    List<Issue> all = sorted(context);
                    StringBuilder findings = new StringBuilder();
                    for (int i = 0; i < all.size(); i++) {
                        Issue issue = all.get(i);
                        if (i > 0) findings.append(',');
                        findings.append("{\"key\":").append(AgentHttp.quote(issue.dedupeKey()))
                                .append(",\"title\":").append(AgentHttp.quote(issue.title()))
                                .append(",\"severity\":").append(AgentHttp.quote(issue.severity().label()))
                                .append(",\"host\":").append(AgentHttp.quote(issue.host()))
                                .append(",\"path\":").append(AgentHttp.quote(issue.path()))
                                .append(",\"falsePositive\":").append(issue.falsePositive()).append('}');
                    }
                    String json = "{\"generated\":" + AgentHttp.quote(Instant.now().toString())
                            + ",\"counts\":" + TriageSummary.fromIssues(all).json()
                            + ",\"findings\":[" + findings + "]}";
                    write(file, json);
                    return "{\"saved\":" + AgentHttp.quote(file.getFileName().toString())
                            + ",\"findings\":" + all.size() + "}";
                });
    }

    private static AgentTool compareSnapshotTool(SuiteContext context, Path workspace) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"name\":{\"type\":\"string\",\"maxLength\":64}},"
                + "\"required\":[\"name\"],\"additionalProperties\":false}";
        return new AgentTool("compare_findings_snapshot", "Compare with snapshot",
                "Compares the current findings with a saved snapshot and lists added and resolved titles.",
                AgentTool.Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("name"));
                    String name = ToolArgs.text(args, "name", 64, true);
                    Path file = existing(workspace, "snapshots", name, ".json");
                    JsonValue saved = JsonValue.parseStrict(read(file));
                    Map<String, String> before = titles(saved.get("findings"));
                    Map<String, String> after = new LinkedHashMap<>();
                    for (Issue issue : sorted(context)) after.put(issue.dedupeKey(), issue.title());
                    List<String> added = new ArrayList<>();
                    for (Map.Entry<String, String> entry : after.entrySet()) {
                        if (!before.containsKey(entry.getKey())) added.add(entry.getValue());
                    }
                    List<String> resolved = new ArrayList<>();
                    for (Map.Entry<String, String> entry : before.entrySet()) {
                        if (!after.containsKey(entry.getKey())) resolved.add(entry.getValue());
                    }
                    JsonValue oldCounts = saved.get("counts");
                    int[] previous = oldCounts == null ? new int[4]
                            : new int[]{count(oldCounts, "high"), count(oldCounts, "medium"),
                                         count(oldCounts, "low"), count(oldCounts, "information")};
                    TriageSummary now = TriageSummary.fromIssues(context.issues());
                    return "{\"snapshot\":" + AgentHttp.quote(file.getFileName().toString())
                            + ",\"previous\":" + new TriageSummary(previous[0], previous[1], previous[2], previous[3]).json()
                            + ",\"current\":" + now.json()
                            + ",\"delta\":{\"high\":" + (now.high() - previous[0])
                            + ",\"medium\":" + (now.medium() - previous[1])
                            + ",\"low\":" + (now.low() - previous[2])
                            + ",\"information\":" + (now.information() - previous[3]) + "}"
                            + ",\"added\":" + strings(added, 50)
                            + ",\"resolved\":" + strings(resolved, 50) + "}";
                });
    }

    private static AgentTool writeReportTool(SuiteContext context, Path workspace) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"name\":{\"type\":\"string\",\"maxLength\":64},"
                + "\"includeDetail\":{\"type\":\"boolean\"}},"
                + "\"additionalProperties\":false}";
        return new AgentTool("write_findings_report", "Write findings report",
                "Writes a Markdown findings report, grouped by severity, to the agent workspace.",
                AgentTool.Effect.WRITE, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("name", "includeDetail"));
                    String name = ToolArgs.text(args, "name", 64, false);
                    if (name.isBlank()) name = "report-" + Instant.now().toEpochMilli();
                    boolean includeDetail = ToolArgs.bool(args, "includeDetail", true);
                    Path file = file(workspace, "reports", name, ".md");
                    List<Issue> all = sorted(context);
                    String markdown = report(all, includeDetail);
                    write(file, markdown);
                    return "{\"saved\":" + AgentHttp.quote(file.getFileName().toString())
                            + ",\"bytes\":" + markdown.getBytes(StandardCharsets.UTF_8).length
                            + ",\"findings\":" + all.size() + "}";
                });
    }

    // ---- rendering ---------------------------------------------------------

    private static String report(List<Issue> findings, boolean includeDetail) {
        StringBuilder out = new StringBuilder("# Findings report\n\nGenerated: ")
                .append(Instant.now()).append("\n\n");
        TriageSummary counts = TriageSummary.fromIssues(findings);
        out.append("Counts: High ").append(counts.high()).append(", Medium ").append(counts.medium())
                .append(", Low ").append(counts.low()).append(", Information ").append(counts.information())
                .append("\n");
        for (Issue.Severity severity : Issue.Severity.values()) {
            List<Issue> group = new ArrayList<>();
            for (Issue issue : findings) if (issue.severity() == severity && !issue.falsePositive()) group.add(issue);
            if (group.isEmpty()) continue;
            out.append("\n## ").append(severity.label()).append(" (").append(group.size()).append(")\n");
            for (Issue issue : group) {
                out.append("\n### ").append(oneLine(issue.title())).append("\n\n- Location: ")
                        .append(oneLine(issue.host())).append(oneLine(issue.path()));
                if (issue.param() != null && !issue.param().isBlank()) out.append(" [").append(oneLine(issue.param())).append(']');
                out.append("\n- Confidence: ").append(issue.confidence().label()).append('\n');
                if (issue.cwe() > 0) out.append("- CWE-").append(issue.cwe()).append('\n');
                if (issue.wasc() > 0) out.append("- WASC-").append(issue.wasc()).append('\n');
                if (issue.locationCount() > 1) out.append("- Locations: ").append(issue.locationCount()).append('\n');
                if (!includeDetail) continue;
                if (!issue.detail().isBlank()) out.append("\n").append(issue.detail().strip()).append('\n');
                if (!issue.remediation().isBlank()) out.append("\nRemediation: ").append(issue.remediation().strip()).append('\n');
                if (!issue.evidence().isBlank()) out.append("\nEvidence: `").append(oneLine(issue.evidence())).append("`\n");
            }
        }
        return out.toString();
    }

    private static String compact(Issue issue, int id) {
        return "{\"id\":" + id + ",\"title\":" + AgentHttp.quote(issue.title())
                + ",\"severity\":" + AgentHttp.quote(issue.severity().label())
                + ",\"confidence\":" + AgentHttp.quote(issue.confidence().label())
                + ",\"host\":" + AgentHttp.quote(issue.host())
                + ",\"path\":" + AgentHttp.quote(issue.path())
                + optional("parameter", issue.param())
                + ",\"locations\":" + issue.locationCount()
                + ",\"falsePositive\":" + issue.falsePositive() + "}";
    }

    private static boolean matches(Issue issue, String needle) {
        if (issue.title().toLowerCase(Locale.ROOT).contains(needle)) return true;
        if (issue.path().toLowerCase(Locale.ROOT).contains(needle)) return true;
        if (issue.param() != null && issue.param().toLowerCase(Locale.ROOT).contains(needle)) return true;
        if (issue.evidence().toLowerCase(Locale.ROOT).contains(needle)) return true;
        if (issue.detail().toLowerCase(Locale.ROOT).contains(needle)) return true;
        for (String tag : issue.tags()) if (tag.toLowerCase(Locale.ROOT).contains(needle)) return true;
        return false;
    }

    private static String listing(Path workspace, String folder) {
        Path dir = workspace.resolve(folder);
        if (!Files.isDirectory(dir)) return "[]";
        List<Path> files = new ArrayList<>();
        try (Stream<Path> stream = Files.list(dir)) {
            stream.filter(Files::isRegularFile).sorted().limit(50).forEach(files::add);
        } catch (IOException e) {
            return "[]";
        }
        StringBuilder json = new StringBuilder("[");
        for (int i = 0; i < files.size(); i++) {
            Path file = files.get(i);
            if (i > 0) json.append(',');
            try {
                json.append("{\"name\":").append(AgentHttp.quote(file.getFileName().toString()))
                        .append(",\"bytes\":").append(Files.size(file))
                        .append(",\"modified\":").append(AgentHttp.quote(
                                Instant.ofEpochMilli(Files.getLastModifiedTime(file).toMillis()).toString()))
                        .append('}');
            } catch (IOException e) {
                json.append("{\"name\":").append(AgentHttp.quote(file.getFileName().toString())).append('}');
            }
        }
        return json.append(']').toString();
    }

    private static String strings(List<String> values, int limit) {
        StringBuilder json = new StringBuilder("[");
        for (int i = 0; i < values.size() && i < limit; i++) {
            if (i > 0) json.append(',');
            json.append(AgentHttp.quote(oneLine(values.get(i))));
        }
        if (values.size() > limit) json.append(',').append(AgentHttp.quote("… and " + (values.size() - limit) + " more"));
        return json.append(']').toString();
    }

    private static Map<String, String> titles(JsonValue findings) {
        Map<String, String> out = new LinkedHashMap<>();
        if (findings == null || !findings.isArray()) return out;
        for (JsonValue finding : findings.asArray()) {
            JsonValue key = finding.get("key");
            JsonValue title = finding.get("title");
            if (key != null && key.isString()) {
                out.put(key.asString(), title != null && title.isString() ? title.asString() : "");
            }
        }
        return out;
    }

    private static int count(JsonValue counts, String key) {
        JsonValue value = counts.get(key);
        return value != null && value.isNumber() ? Integer.parseInt(value.raw()) : 0;
    }

    public static List<Issue> sortedIssues(SuiteContext context) { return sorted(context); }

    private static List<Issue> sorted(SuiteContext context) {
        List<Issue> issues = context.issues();
        issues.sort(Comparator.comparingInt(Issue::rank).thenComparing(Issue::dedupeKey));
        return issues;
    }

    static Issue.Severity severity(String value) {
        if (value == null || value.isBlank() || "any".equalsIgnoreCase(value)) return null;
        for (Issue.Severity severity : Issue.Severity.values()) {
            if (severity.name().equalsIgnoreCase(value)) return severity;
        }
        throw new IllegalArgumentException("Severity must be high, medium, low, or information.");
    }

    static Issue.Confidence confidence(String value) {
        if (value == null || value.isBlank() || "any".equalsIgnoreCase(value)) return null;
        for (Issue.Confidence confidence : Issue.Confidence.values()) {
            if (confidence.name().equalsIgnoreCase(value)) return confidence;
        }
        throw new IllegalArgumentException("Confidence must be certain, firm, or tentative.");
    }

    private static String clip(String text) {
        if (text == null) return "";
        String trimmed = text.strip();
        return trimmed.length() <= MAX_FIELD_CHARS ? trimmed : trimmed.substring(0, MAX_FIELD_CHARS) + "…";
    }

    private static String oneLine(String text) {
        return text == null ? "" : text.replace('\r', ' ').replace('\n', ' ').strip();
    }

    private static String optional(String key, String value) {
        return value == null || value.isBlank() ? "" : "," + AgentHttp.quote(key) + ":" + AgentHttp.quote(value);
    }

    private static String bounded(String text) {
        return text.length() <= MAX_RESULT_CHARS ? text
                : "{\"error\":\"The result is too large. Use a filter or a lower limit.\"}";
    }

    // ---- workspace files ---------------------------------------------------

    private static Path file(Path workspace, String folder, String name, String suffix) throws IOException {
        if (!name.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}") || name.contains("..")) {
            throw new IllegalArgumentException("Use 1-64 letters, digits, dots, dashes, or underscores.");
        }
        Path dir = directory(workspace, folder);
        Path target = dir.resolve(name + suffix).normalize();
        if (!dir.equals(target.getParent()) || Files.isSymbolicLink(target)) {
            throw new IOException("Unsafe workspace path.");
        }
        return target;
    }

    private static Path existing(Path workspace, String folder, String name, String suffix) throws IOException {
        if (!name.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,63}") || name.contains("..")) {
            throw new IllegalArgumentException("Use 1-64 letters, digits, dots, dashes, or underscores.");
        }
        Path base = workspace.toAbsolutePath().normalize();
        Path dir = base.resolve(folder).normalize();
        Path target = dir.resolve(name + suffix).normalize();
        if (!dir.getParent().equals(base) || !dir.equals(target.getParent())
                || Files.isSymbolicLink(dir) || Files.isSymbolicLink(target)
                || !Files.isRegularFile(target, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException("No such file in the agent workspace: " + target.getFileName());
        }
        return target;
    }

    private static Path directory(Path workspace, String folder) throws IOException {
        Path base = workspace.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(base)) throw new IOException("Unsafe workspace path.");
        Files.createDirectories(base);
        Path dir = base.resolve(folder).normalize();
        if (!dir.getParent().equals(base) || Files.isSymbolicLink(dir)) throw new IOException("Unsafe workspace path.");
        Files.createDirectories(dir);
        if (!dir.toRealPath().getParent().equals(base.toRealPath())) throw new IOException("Unsafe workspace path.");
        return dir;
    }

    private static void write(Path file, String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_FILE_BYTES) throw new IOException("The file would be larger than 2 MiB.");
        try {
            Files.write(file, bytes, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } catch (java.nio.file.FileAlreadyExistsException e) {
            throw new IllegalArgumentException("A file with that name already exists.");
        }
    }

    private static String read(Path file) throws IOException {
        if (Files.size(file) > MAX_FILE_BYTES) throw new IOException("The snapshot is larger than 2 MiB.");
        return Files.readString(file, StandardCharsets.UTF_8);
    }

    /** JSON argument access with a fixed shape, so a model cannot pass anything unexpected. */
    static final class ToolArgs {
        private ToolArgs() { }

        static JsonValue object(JsonValue args) throws IOException {
            if (args == null || args.isNull()) return JsonValue.parseStrict("{}");
            if (!args.isObject()) throw new IllegalArgumentException("Arguments must be a JSON object.");
            return args;
        }

        static void noUnknown(JsonValue args, Set<String> allowed) {
            for (String key : args.keys()) {
                if (!allowed.contains(key)) throw new IllegalArgumentException("Unknown argument: " + key);
            }
        }

        static String text(JsonValue args, String name, int maxLength, boolean required) {
            JsonValue value = args.get(name);
            if (value == null || value.isNull()) {
                if (required) throw new IllegalArgumentException("Missing argument: " + name);
                return "";
            }
            if (!value.isString()) throw new IllegalArgumentException(name + " must be a string.");
            String text = value.asString();
            if (text.length() > maxLength) throw new IllegalArgumentException(name + " is too long.");
            return text;
        }

        static boolean bool(JsonValue args, String name, boolean fallback) {
            JsonValue value = args.get(name);
            if (value == null || value.isNull()) return fallback;
            if (!value.isBoolean()) throw new IllegalArgumentException(name + " must be true or false.");
            return "true".equals(value.raw());
        }

        static int integer(JsonValue args, String name, int fallback, int min, int max) {
            JsonValue value = args.get(name);
            if (value == null || value.isNull()) {
                if (fallback < 0) throw new IllegalArgumentException("Missing argument: " + name);
                return fallback;
            }
            if (!value.isNumber() || !value.raw().matches("-?[0-9]{1,9}")) {
                throw new IllegalArgumentException(name + " must be a whole number.");
            }
            int number = Integer.parseInt(value.raw());
            if (number < min || number > max) {
                throw new IllegalArgumentException(name + " is out of range.");
            }
            return number;
        }
    }
}
