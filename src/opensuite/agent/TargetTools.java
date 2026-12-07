package opensuite.agent;

import opensuite.agent.AgentTool.Effect;
import opensuite.agent.ToolRegistry.ToolArgs;
import opensuite.core.Alert;
import opensuite.core.HttpClient;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.LogEntry;
import opensuite.core.ProjectOptions;
import opensuite.core.ScanTask;
import opensuite.core.Scope;
import opensuite.core.SuiteContext;
import opensuite.spider.Cdp.JsonValue;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static opensuite.agent.AgentHttp.quote;

final class TargetTools {
    static final String AGENT_SOURCE = "agent";
    private static final int MAX_LIST = 100;
    private static final int MAX_BODY_BYTES = 64 * 1024;
    private static final int MAX_SCAN_ENTRIES = 20_000;
    private static final int MAX_MATCH_BYTES = 256 * 1024;
    private static final int MAX_HEADER_CHARS = 4_000;
    private static final int MAX_BODY_CHARS = 8_000;
    private static final Pattern TOKEN = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}");
    private static final Pattern METHOD = Pattern.compile("[A-Z]{3,10}");
    private static final Set<String> RESERVED_HEADERS = Set.of("host", "content-length", "transfer-encoding", "connection");
    private static final String NO_ARGUMENTS = "{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false}";

    static final class Refused extends IOException {
        Refused(String message) { super(message); }
    }

    private TargetTools() { }

    static List<AgentTool> create(SuiteContext context, Attachments attachments) {
        return List.of(
                scopeTool(context),
                listHistoryTool(context),
                getMessageTool(context),
                searchHistoryTool(context),
                siteMapTool(context),
                sendRequestTool(context),
                startScanTool(context),
                startCrawlTool(context),
                scanTasksTool(context),
                setFindingStateTool(context),
                createFindingTool(context),
                addNoteTool(context),
                sendToRepeaterTool(context),
                compareMessagesTool(context),
                alertsTool(context),
                attachmentTool(attachments),
                codecTool());
    }

    private static AgentTool scopeTool(SuiteContext context) {
        return new AgentTool("get_scope", "Project scope",
                "Shows the include and exclude rules of the project scope. Tools that contact a target only work inside it. Takes no arguments.",
                Effect.READ, NO_ARGUMENTS, args -> {
                    ToolArgs.noUnknown(args, Set.of());
                    Scope scope = context.scope();
                    return "{\"empty\":" + scope.isEmpty()
                            + ",\"include\":" + rules(scope.include())
                            + ",\"exclude\":" + rules(scope.exclude())
                            + ",\"canScan\":" + context.canScan() + "}";
                });
    }

    static String describeScope(SuiteContext context) {
        Scope scope = context.scope();
        if (scope.isEmpty()) return "";
        StringBuilder out = new StringBuilder();
        int shown = 0;
        for (Scope.Rule rule : scope.include()) {
            if (!rule.enabled) continue;
            if (shown++ == 20) { out.append("- ...\n"); break; }
            out.append("- include ").append(rule.describe()).append('\n');
        }
        shown = 0;
        for (Scope.Rule rule : scope.exclude()) {
            if (!rule.enabled) continue;
            if (shown++ == 20) { out.append("- ...\n"); break; }
            out.append("- exclude ").append(rule.describe()).append('\n');
        }
        return out.toString();
    }

    private static String rules(List<Scope.Rule> rules) {
        StringBuilder out = new StringBuilder("[");
        boolean first = true;
        for (Scope.Rule rule : rules) {
            if (!rule.enabled) continue;
            if (!first) out.append(',');
            out.append(quote(rule.describe()));
            first = false;
        }
        return out.append(']').toString();
    }

    private static AgentTool listHistoryTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"host\":{\"type\":\"string\",\"maxLength\":200},"
                + "\"method\":{\"type\":\"string\",\"maxLength\":10},"
                + "\"status\":{\"type\":\"integer\",\"minimum\":100,\"maximum\":599},"
                + "\"source\":{\"type\":\"string\",\"maxLength\":32,\"description\":\"Tool that made the request, such as proxy, repeater or agent.\"},"
                + "\"pathContains\":{\"type\":\"string\",\"maxLength\":200},"
                + "\"inScopeOnly\":{\"type\":\"boolean\"},"
                + "\"includeScanner\":{\"type\":\"boolean\"},"
                + "\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":" + MAX_LIST + "},"
                + "\"before\":{\"type\":\"integer\",\"minimum\":1,\"description\":\"Entry number to continue from; returns older entries.\"}},"
                + "\"additionalProperties\":false}";
        return new AgentTool("list_history", "List HTTP history",
                "Lists captured requests, newest first, without their bodies. Use get_message for the full request and response.",
                Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("host", "method", "status", "source", "pathContains", "inScopeOnly",
                            "includeScanner", "limit", "before"));
                    String host = ToolArgs.text(args, "host", 200, false).toLowerCase(Locale.ROOT);
                    String method = ToolArgs.text(args, "method", 10, false).toUpperCase(Locale.ROOT);
                    int status = ToolArgs.integer(args, "status", 0, 0, 599);
                    String source = ToolArgs.text(args, "source", 32, false);
                    String path = ToolArgs.text(args, "pathContains", 200, false).toLowerCase(Locale.ROOT);
                    boolean scoped = ToolArgs.bool(args, "inScopeOnly", false);
                    boolean scanner = ToolArgs.bool(args, "includeScanner", false);
                    int limit = ToolArgs.integer(args, "limit", 25, 1, MAX_LIST);
                    int before = ToolArgs.integer(args, "before", 0, 0, Integer.MAX_VALUE);
                    List<LogEntry> all = context.store().all();
                    StringBuilder rows = new StringBuilder();
                    int returned = 0;
                    int next = 0;
                    for (int i = all.size() - 1; i >= 0; i--) {
                        LogEntry entry = all.get(i);
                        if (before > 0 && entry.number() >= before) continue;
                        if (!scanner && ProjectOptions.AUDIT_TOOL.equals(entry.tool())) continue;
                        if (!host.isEmpty() && !entry.service().host().toLowerCase(Locale.ROOT).contains(host)) continue;
                        if (!method.isEmpty() && !method.equals(entry.method())) continue;
                        if (status != 0 && entry.status() != status) continue;
                        if (!source.isEmpty() && !source.equalsIgnoreCase(entry.tool())) continue;
                        if (!path.isEmpty() && !entry.pathAndQuery().toLowerCase(Locale.ROOT).contains(path)) continue;
                        if (scoped && !context.scope().isInScope(entry)) continue;
                        if (returned == limit) {
                            next = entry.number() + 1;
                            break;
                        }
                        if (returned > 0) rows.append(',');
                        rows.append(entryJson(context, entry));
                        returned++;
                    }
                    return "{\"total\":" + all.size() + ",\"returned\":" + returned
                            + (next > 0 ? ",\"before\":" + next : "") + ",\"entries\":[" + rows + "]}";
                });
    }

    private static String entryJson(SuiteContext context, LogEntry entry) {
        String title = "";
        try { title = entry.title(); } catch (RuntimeException ignored) { }
        String mime = "";
        try { mime = entry.mimeType(); } catch (RuntimeException ignored) { }
        boolean inScope = false;
        try { inScope = context.scope().isInScope(entry); } catch (RuntimeException ignored) { }
        return "{\"number\":" + entry.number() + ",\"source\":" + quote(entry.tool())
                + ",\"method\":" + quote(entry.method()) + ",\"url\":" + quote(entry.url())
                + ",\"status\":" + entry.status() + ",\"length\":" + entry.responseLen()
                + (mime == null || mime.isBlank() ? "" : ",\"mime\":" + quote(mime))
                + (title == null || title.isBlank() ? "" : ",\"title\":" + quote(clip(title, 120)))
                + (entry.notes().isBlank() ? "" : ",\"notes\":" + quote(clip(entry.notes(), 200)))
                + ",\"parameters\":" + entry.hasParameters() + ",\"inScope\":" + inScope + "}";
    }

    private static LogEntry entry(SuiteContext context, int number) {
        for (LogEntry entry : context.store().all()) if (entry.number() == number) return entry;
        throw new IllegalArgumentException("No history entry has number " + number + ".");
    }

    private static AgentTool getMessageTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"number\":{\"type\":\"integer\",\"minimum\":1},"
                + "\"part\":{\"type\":\"string\",\"enum\":[\"both\",\"request\",\"response\"]},"
                + "\"maxBodyChars\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":" + MAX_BODY_CHARS + "}},"
                + "\"required\":[\"number\"],\"additionalProperties\":false}";
        return new AgentTool("get_message", "Get HTTP message",
                "Returns the request and response of one history entry: headers in full and the body clipped to maxBodyChars.",
                Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("number", "part", "maxBodyChars"));
                    int number = ToolArgs.integer(args, "number", -1, 1, Integer.MAX_VALUE);
                    String part = ToolArgs.text(args, "part", 10, false);
                    int maxBody = ToolArgs.integer(args, "maxBodyChars", 4000, 0, MAX_BODY_CHARS);
                    LogEntry entry = entry(context, number);
                    StringBuilder out = new StringBuilder("{\"number\":" + number + ",\"url\":" + quote(entry.url()));
                    if (!"response".equals(part)) {
                        HttpMessage request = entry.request();
                        out.append(",\"request\":").append(request == null ? "null" : render(request, maxBody, false));
                    }
                    if (!"request".equals(part)) {
                        HttpMessage response = entry.response();
                        out.append(",\"response\":").append(response == null ? "null" : render(response, maxBody, true));
                    }
                    return out.append('}').toString();
                });
    }

    static String render(HttpMessage message, int maxBody, boolean unpack) {
        HttpMessage copy = message.copy();
        if (unpack) {
            try { HttpClient.unpack(copy); } catch (RuntimeException | LinkageError ignored) { }
        }
        String headers = copy.headerText();
        boolean headersClipped = headers.length() > MAX_HEADER_CHARS;
        byte[] body = copy.body();
        String bodyText;
        String note = "";
        if (body.length == 0) {
            bodyText = "";
        } else if (binary(body)) {
            bodyText = "";
            note = "binary body, " + body.length + " bytes";
        } else {
            String text = new String(body, StandardCharsets.UTF_8);
            if (text.length() > maxBody) {
                bodyText = text.substring(0, maxBody);
                note = "body clipped at " + maxBody + " of " + text.length() + " characters";
            } else {
                bodyText = text;
            }
        }
        return "{\"headers\":" + quote(clip(headers, MAX_HEADER_CHARS))
                + ",\"bodyBytes\":" + body.length
                + ",\"body\":" + quote(bodyText)
                + (note.isEmpty() && !headersClipped ? "" : ",\"note\":" + quote(note + (headersClipped ? "; headers clipped" : "")))
                + "}";
    }

    private static boolean binary(byte[] body) {
        int check = Math.min(body.length, 1024);
        int control = 0;
        for (int i = 0; i < check; i++) {
            int b = body[i] & 0xFF;
            if (b == 0) return true;
            if (b < 9 || b > 13 && b < 32) control++;
        }
        return control * 10 > check;
    }

    private static AgentTool searchHistoryTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"query\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":200},"
                + "\"where\":{\"type\":\"string\",\"enum\":[\"any\",\"url\",\"request\",\"response\"]},"
                + "\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":50}},"
                + "\"required\":[\"query\"],\"additionalProperties\":false}";
        return new AgentTool("search_history", "Search HTTP history",
                "Case-insensitive text search through captured URLs, requests and responses, newest first. Returns a snippet for each match.",
                Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("query", "where", "limit"));
                    String query = ToolArgs.text(args, "query", 200, true);
                    if (query.isBlank()) throw new IllegalArgumentException("Give a non-empty query.");
                    String where = ToolArgs.text(args, "where", 10, false);
                    int limit = ToolArgs.integer(args, "limit", 20, 1, 50);
                    String needle = query.toLowerCase(Locale.ROOT);
                    boolean any = where.isEmpty() || "any".equals(where);
                    boolean url = any || "url".equals(where);
                    boolean request = any || "request".equals(where);
                    boolean response = any || "response".equals(where);
                    List<LogEntry> all = context.store().all();
                    StringBuilder rows = new StringBuilder();
                    int scanned = 0;
                    int matched = 0;
                    for (int i = all.size() - 1; i >= 0 && scanned < MAX_SCAN_ENTRIES; i--) {
                        LogEntry entry = all.get(i);
                        if (ProjectOptions.AUDIT_TOOL.equals(entry.tool())) continue;
                        scanned++;
                        String place = null;
                        String snippet = null;
                        if (url) {
                            snippet = snippet(entry.url(), needle);
                            if (snippet != null) place = "url";
                        }
                        if (snippet == null && request && entry.hasRequest()) {
                            snippet = snippet(text(entry.request()), needle);
                            if (snippet != null) place = "request";
                        }
                        if (snippet == null && response && entry.hasResponse()) {
                            snippet = snippet(text(entry.response()), needle);
                            if (snippet != null) place = "response";
                        }
                        if (snippet == null) continue;
                        matched++;
                        if (matched > limit) continue;
                        if (matched > 1) rows.append(',');
                        rows.append("{\"number\":").append(entry.number()).append(",\"method\":").append(quote(entry.method()))
                                .append(",\"url\":").append(quote(entry.url())).append(",\"status\":").append(entry.status())
                                .append(",\"in\":").append(quote(place)).append(",\"snippet\":").append(quote(snippet)).append('}');
                    }
                    return "{\"query\":" + quote(query) + ",\"scanned\":" + scanned + ",\"matched\":" + matched
                            + ",\"returned\":" + Math.min(matched, limit) + ",\"entries\":[" + rows + "]}";
                });
    }

    private static String text(HttpMessage message) {
        if (message == null) return "";
        byte[] raw = message.raw();
        int length = Math.min(raw.length, MAX_MATCH_BYTES);
        return new String(raw, 0, length, StandardCharsets.UTF_8);
    }

    private static String snippet(String haystack, String lowerNeedle) {
        if (haystack == null || haystack.isEmpty()) return null;
        int at = haystack.toLowerCase(Locale.ROOT).indexOf(lowerNeedle);
        if (at < 0) return null;
        int from = Math.max(0, at - 60);
        int to = Math.min(haystack.length(), at + lowerNeedle.length() + 60);
        return haystack.substring(from, to).replaceAll("[\\r\\n]+", " ");
    }

    private static AgentTool siteMapTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"host\":{\"type\":\"string\",\"maxLength\":200},"
                + "\"inScopeOnly\":{\"type\":\"boolean\"},"
                + "\"limit\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":200}},"
                + "\"additionalProperties\":false}";
        return new AgentTool("list_sitemap", "List site map",
                "Lists the distinct paths seen in history, grouped by host, with methods, status codes and whether parameters were seen.",
                Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("host", "inScopeOnly", "limit"));
                    String host = ToolArgs.text(args, "host", 200, false).toLowerCase(Locale.ROOT);
                    boolean scoped = ToolArgs.bool(args, "inScopeOnly", false);
                    int limit = ToolArgs.integer(args, "limit", 100, 1, 200);
                    Map<String, Node> nodes = new TreeMap<>();
                    int scanned = 0;
                    List<LogEntry> all = context.store().all();
                    for (int i = all.size() - 1; i >= 0 && scanned < 50_000; i--) {
                        LogEntry entry = all.get(i);
                        if (entry.offSiteMap()) continue;
                        scanned++;
                        if (!host.isEmpty() && !entry.service().host().toLowerCase(Locale.ROOT).contains(host)) continue;
                        if (scoped && !context.scope().isInScope(entry)) continue;
                        String path = entry.requestPath();
                        Node node = nodes.computeIfAbsent(entry.service().url() + path, key -> new Node());
                        node.methods.add(entry.method());
                        if (entry.status() > 0) node.statuses.add(entry.status());
                        node.params |= entry.hasParameters();
                        node.count++;
                        if (node.latest == 0) node.latest = entry.number();
                    }
                    StringBuilder rows = new StringBuilder();
                    int returned = 0;
                    for (Map.Entry<String, Node> item : nodes.entrySet()) {
                        if (returned == limit) break;
                        Node node = item.getValue();
                        if (returned++ > 0) rows.append(',');
                        rows.append("{\"url\":").append(quote(item.getKey())).append(",\"methods\":").append(array(node.methods))
                                .append(",\"statuses\":").append(numbers(node.statuses)).append(",\"requests\":").append(node.count)
                                .append(",\"parameters\":").append(node.params).append(",\"latest\":").append(node.latest).append('}');
                    }
                    return "{\"paths\":" + nodes.size() + ",\"returned\":" + returned + ",\"items\":[" + rows + "]}";
                });
    }

    private static final class Node {
        final Set<String> methods = new LinkedHashSet<>();
        final Set<Integer> statuses = new LinkedHashSet<>();
        boolean params;
        int count;
        int latest;
    }

    private static String array(Set<String> values) {
        StringBuilder out = new StringBuilder("[");
        boolean first = true;
        for (String value : values) {
            if (!first) out.append(',');
            out.append(quote(value));
            first = false;
        }
        return out.append(']').toString();
    }

    private static String numbers(Set<Integer> values) {
        StringBuilder out = new StringBuilder("[");
        boolean first = true;
        for (Integer value : values) {
            if (!first) out.append(',');
            out.append(value);
            first = false;
        }
        return out.append(']').toString();
    }

    static void requireScope(SuiteContext context, HttpService service, String path) throws Refused {
        Scope scope = context.scope();
        if (scope.isEmpty()) {
            throw new Refused("The project scope is empty. The operator must define a scope before any target is contacted.");
        }
        String where = path == null || path.isEmpty() ? "/" : path;
        if (!scope.isInScope(service, where)) {
            throw new Refused("Out of scope: " + service.url() + where + ". Requests are limited to the project scope.");
        }
    }

    private static HttpService service(URI uri) {
        boolean secure = "https".equalsIgnoreCase(uri.getScheme());
        int port = uri.getPort() == -1 ? (secure ? 443 : 80) : uri.getPort();
        String host = uri.getHost();
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        return new HttpService(host, port, secure);
    }

    private static String pathOf(URI uri) {
        String path = uri.getRawPath();
        return path == null || path.isEmpty() ? "/" : path;
    }

    private static AgentTool sendRequestTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"url\":{\"type\":\"string\",\"maxLength\":2000,\"description\":\"Absolute http or https URL inside the project scope.\"},"
                + "\"method\":{\"type\":\"string\",\"maxLength\":10},"
                + "\"headers\":{\"type\":\"object\",\"additionalProperties\":{\"type\":\"string\"}},"
                + "\"body\":{\"type\":\"string\",\"maxLength\":" + MAX_BODY_BYTES + "},"
                + "\"followRedirects\":{\"type\":\"boolean\"},"
                + "\"timeoutSeconds\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":60},"
                + "\"maxBodyChars\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":" + MAX_BODY_CHARS + "}},"
                + "\"required\":[\"url\"],\"additionalProperties\":false}";
        return new AgentTool("send_request", "Send HTTP request",
                "Sends one HTTP request to an in-scope target and records it in history. Refused for any URL outside the project scope.",
                Effect.ACTIVE, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("url", "method", "headers", "body", "followRedirects", "timeoutSeconds", "maxBodyChars"));
                    URI uri = target(ToolArgs.text(args, "url", 2000, true));
                    HttpService service = service(uri);
                    String rawPath = pathOf(uri);
                    String targetPath = rawPath + (uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery());
                    requireScope(context, service, rawPath);
                    String method = ToolArgs.text(args, "method", 10, false).toUpperCase(Locale.ROOT);
                    if (method.isEmpty()) method = "GET";
                    if (!METHOD.matcher(method).matches() || "CONNECT".equals(method)) {
                        throw new IllegalArgumentException("Use a standard method such as GET or POST.");
                    }
                    String body = ToolArgs.text(args, "body", MAX_BODY_BYTES, false);
                    byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
                    if (bodyBytes.length > MAX_BODY_BYTES) throw new IllegalArgumentException("body is too long.");
                    Map<String, String> headers = headers(args.get("headers"));
                    StringBuilder raw = new StringBuilder(method).append(' ').append(targetPath).append(" HTTP/1.1\r\n");
                    raw.append("Host: ").append(service.host().contains(":") ? "[" + service.host() + "]" : service.host());
                    if (!service.defaultPort()) raw.append(':').append(service.port());
                    raw.append("\r\n");
                    boolean hasAgent = false;
                    boolean hasAccept = false;
                    for (Map.Entry<String, String> header : headers.entrySet()) {
                        String name = header.getKey().toLowerCase(Locale.ROOT);
                        hasAgent |= name.equals("user-agent");
                        hasAccept |= name.equals("accept");
                        raw.append(header.getKey()).append(": ").append(header.getValue()).append("\r\n");
                    }
                    if (!hasAgent) raw.append("User-Agent: Mozilla/5.0 (compatible; OpenSuite)\r\n");
                    if (!hasAccept) raw.append("Accept: */*\r\n");
                    raw.append("Connection: close\r\n");
                    if (bodyBytes.length > 0 || method.equals("POST") || method.equals("PUT") || method.equals("PATCH")) {
                        raw.append("Content-Length: ").append(bodyBytes.length).append("\r\n");
                    }
                    raw.append("\r\n");
                    byte[] head = raw.toString().getBytes(StandardCharsets.ISO_8859_1);
                    byte[] bytes = new byte[head.length + bodyBytes.length];
                    System.arraycopy(head, 0, bytes, 0, head.length);
                    System.arraycopy(bodyBytes, 0, bytes, head.length, bodyBytes.length);
                    HttpMessage request = new HttpMessage(bytes);

                    int timeout = ToolArgs.integer(args, "timeoutSeconds", 20, 1, 60) * 1000;
                    int maxBody = ToolArgs.integer(args, "maxBodyChars", 4000, 0, MAX_BODY_CHARS);
                    HttpClient.Options options = new HttpClient.Options();
                    options.connectTimeoutMs = Math.min(timeout, 15_000);
                    options.readTimeoutMs = timeout;
                    options.followRedirects = ToolArgs.bool(args, "followRedirects", false);
                    options.redirectFilter = (from, to) -> context.scope().isInScope(to, "/");
                    options.session = context.sessions();
                    options.sessionTool = AGENT_SOURCE;
                    long started = System.currentTimeMillis();
                    HttpClient.Result result = new HttpClient().send(service, request, options);
                    long millis = System.currentTimeMillis() - started;
                    if (!result.ok()) throw new IOException("Request failed: " + result.error);
                    LogEntry entry = new LogEntry(AGENT_SOURCE, service, request);
                    entry.setResponse(result.response);
                    entry.setRemoteIp(result.remoteIp);
                    entry.setDurationMillis(millis);
                    context.store().add(entry);
                    context.siteMapChanged(entry);
                    return "{\"history\":" + entry.number() + ",\"status\":" + result.response.statusCode()
                            + ",\"millis\":" + millis + ",\"redirects\":" + result.redirectsFollowed
                            + ",\"response\":" + render(result.response, maxBody, true) + "}";
                });
    }

    private static URI target(String text) {
        URI uri;
        try {
            uri = URI.create(text.strip());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("url is not a valid URL.");
        }
        String scheme = uri.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
                || uri.getHost() == null || uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("url must be an absolute http or https URL without credentials.");
        }
        return uri;
    }

    private static Map<String, String> headers(JsonValue value) {
        Map<String, String> out = new LinkedHashMap<>();
        if (value == null || value.isNull()) return out;
        if (!value.isObject()) throw new IllegalArgumentException("headers must be an object of strings.");
        for (String key : value.keys()) {
            JsonValue item = value.get(key);
            if (!TOKEN.matcher(key).matches()) throw new IllegalArgumentException("Invalid header name: " + clip(key, 40));
            if (RESERVED_HEADERS.contains(key.toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("The " + key + " header is set by the tool.");
            }
            if (item == null || !item.isString()) throw new IllegalArgumentException("Header values must be strings.");
            String text = item.asString();
            if (text.length() > 4096 || text.indexOf('\r') >= 0 || text.indexOf('\n') >= 0 || text.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("Invalid value for header " + key + ".");
            }
            if (out.size() >= 40) throw new IllegalArgumentException("Too many headers.");
            out.put(key, text);
        }
        return out;
    }

    private static AgentTool startScanTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"url\":{\"type\":\"string\",\"maxLength\":2000},"
                + "\"audit\":{\"type\":\"boolean\",\"description\":\"Crawl and audit when true (default); crawl only when false.\"}},"
                + "\"required\":[\"url\"],\"additionalProperties\":false}";
        return new AgentTool("start_scan", "Start scan",
                "Starts an Open Suite crawl, and an audit unless audit is false, of an in-scope URL. Follow it with list_scan_tasks.",
                Effect.ACTIVE, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("url", "audit"));
                    URI uri = target(ToolArgs.text(args, "url", 2000, true));
                    requireScope(context, service(uri), pathOf(uri));
                    if (!context.canScan()) throw new IOException("The scanner is not available.");
                    ScanTask task = context.launchScan(uri.toString(), ToolArgs.bool(args, "audit", true));
                    if (task == null) throw new IOException("The scanner did not start a task.");
                    return "{\"task\":" + task.number + ",\"title\":" + quote(task.title()) + ",\"state\":"
                            + quote(task.state().name().toLowerCase(Locale.ROOT)) + "}";
                });
    }

    private static AgentTool startCrawlTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{\"url\":{\"type\":\"string\",\"maxLength\":2000}},"
                + "\"required\":[\"url\"],\"additionalProperties\":false}";
        return new AgentTool("start_crawl", "Start crawl",
                "Starts an Open Suite crawl only, with no audit checks, from an in-scope URL to map the site. Follow it with list_scan_tasks, then list_sitemap and list_history for what it found.",
                Effect.ACTIVE, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("url"));
                    URI uri = target(ToolArgs.text(args, "url", 2000, true));
                    requireScope(context, service(uri), pathOf(uri));
                    if (!context.canScan()) throw new IOException("The scanner is not available.");
                    ScanTask task = context.launchScan(uri.toString(), false);
                    if (task == null) throw new IOException("The scanner did not start a task.");
                    return "{\"task\":" + task.number + ",\"title\":" + quote(task.title()) + ",\"state\":"
                            + quote(task.state().name().toLowerCase(Locale.ROOT)) + "}";
                });
    }

    private static AgentTool scanTasksTool(SuiteContext context) {
        return new AgentTool("list_scan_tasks", "List scan tasks",
                "Lists scanner tasks with state, progress, request count and findings per severity. Takes no arguments.",
                Effect.READ, NO_ARGUMENTS, args -> {
                    ToolArgs.noUnknown(args, Set.of());
                    List<ScanTask> tasks = context.tasks();
                    StringBuilder rows = new StringBuilder();
                    int start = Math.max(0, tasks.size() - 50);
                    for (int i = start; i < tasks.size(); i++) {
                        ScanTask task = tasks.get(i);
                        if (i > start) rows.append(',');
                        rows.append("{\"task\":").append(task.number).append(",\"type\":").append(quote(task.type().name().toLowerCase(Locale.ROOT)))
                                .append(",\"title\":").append(quote(clip(task.title(), 200)))
                                .append(",\"state\":").append(quote(task.state().name().toLowerCase(Locale.ROOT)))
                                .append(",\"progress\":").append(Math.round(task.progress() * 100.0) / 100.0)
                                .append(",\"requests\":").append(task.requests())
                                .append(",\"high\":").append(task.high()).append(",\"medium\":").append(task.medium())
                                .append(",\"low\":").append(task.low()).append(",\"information\":").append(task.info());
                        String failure = task.failure();
                        if (failure != null && !failure.isBlank()) rows.append(",\"failure\":").append(quote(clip(failure, 300)));
                        rows.append('}');
                    }
                    return "{\"tasks\":[" + rows + "]}";
                });
    }

    private static AgentTool setFindingStateTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"id\":{\"type\":\"integer\",\"minimum\":0,\"description\":\"Finding id from list_findings.\"},"
                + "\"falsePositive\":{\"type\":\"boolean\"},"
                + "\"comment\":{\"type\":\"string\",\"maxLength\":2000}},"
                + "\"required\":[\"id\"],\"additionalProperties\":false}";
        return new AgentTool("update_finding", "Update finding",
                "Marks a finding as a false positive or not, and sets its comment. Changes the project.",
                Effect.MODIFY, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("id", "falsePositive", "comment"));
                    int id = ToolArgs.integer(args, "id", -1, 0, Integer.MAX_VALUE);
                    if (args.get("falsePositive") == null && args.get("comment") == null) {
                        throw new IllegalArgumentException("Give falsePositive, comment, or both.");
                    }
                    List<Issue> all = ToolRegistry.sortedIssues(context);
                    if (id >= all.size()) throw new IllegalArgumentException("No finding has that id.");
                    Issue issue = all.get(id);
                    if (args.get("falsePositive") != null) issue.setFalsePositive(ToolArgs.bool(args, "falsePositive", false));
                    if (args.get("comment") != null) issue.setComment(ToolArgs.text(args, "comment", 2000, false));
                    context.issuesChanged();
                    context.touch();
                    return "{\"id\":" + id + ",\"title\":" + quote(issue.title()) + ",\"falsePositive\":" + issue.falsePositive() + "}";
                });
    }

    private static AgentTool createFindingTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"title\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":200},"
                + "\"severity\":{\"type\":\"string\",\"enum\":[\"high\",\"medium\",\"low\",\"information\"]},"
                + "\"confidence\":{\"type\":\"string\",\"enum\":[\"certain\",\"firm\",\"tentative\"]},"
                + "\"url\":{\"type\":\"string\",\"maxLength\":2000,\"description\":\"URL of the affected location, inside the project scope.\"},"
                + "\"parameter\":{\"type\":\"string\",\"maxLength\":200},"
                + "\"detail\":{\"type\":\"string\",\"maxLength\":4000},"
                + "\"remediation\":{\"type\":\"string\",\"maxLength\":2000},"
                + "\"evidence\":{\"type\":\"string\",\"maxLength\":2000},"
                + "\"cwe\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":9999},"
                + "\"history\":{\"type\":\"integer\",\"minimum\":1,\"description\":\"History entry whose request and response prove the finding.\"}},"
                + "\"required\":[\"title\",\"severity\",\"url\",\"detail\"],\"additionalProperties\":false}";
        return new AgentTool("create_finding", "Create finding",
                "Records a finding with the evidence of a captured exchange. Give the history entry number and an evidence quote copied verbatim from it; "
                        + "only then is the finding marked verified and allowed to be certain or firm. Otherwise it is recorded as tentative.",
                Effect.MODIFY, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("title", "severity", "confidence", "url", "parameter", "detail",
                            "remediation", "evidence", "cwe", "history"));
                    String title = ToolArgs.text(args, "title", 200, true).strip();
                    if (title.isEmpty()) throw new IllegalArgumentException("title must not be empty.");
                    URI uri = target(ToolArgs.text(args, "url", 2000, true));
                    HttpService service = service(uri);
                    String path = pathOf(uri);
                    requireScope(context, service, path);
                    Issue.Severity severity = ToolRegistry.severity(ToolArgs.text(args, "severity", 16, true));
                    if (severity == null) throw new IllegalArgumentException("severity must be high, medium, low, or information.");
                    Issue.Confidence confidence = ToolRegistry.confidence(ToolArgs.text(args, "confidence", 16, false));
                    String evidence = ToolArgs.text(args, "evidence", 2000, false);
                    int number = ToolArgs.integer(args, "history", 0, 0, Integer.MAX_VALUE);
                    LogEntry proof = number > 0 ? entry(context, number) : null;
                    boolean verified = proof != null && !evidence.isBlank() && quoted(proof, evidence);
                    String note = "";
                    if (confidence == null) {
                        confidence = Issue.Confidence.TENTATIVE;
                    } else if (!verified && confidence != Issue.Confidence.TENTATIVE) {
                        confidence = Issue.Confidence.TENTATIVE;
                        note = "Recorded as tentative: certain and firm need a history entry and an evidence quote that appears verbatim in it.";
                    }
                    Issue.Builder builder = Issue.builder(title).severity(severity)
                            .confidence(confidence)
                            .service(service).path(path)
                            .detail(ToolArgs.text(args, "detail", 4000, true))
                            .remediation(ToolArgs.text(args, "remediation", 2000, false))
                            .evidence(evidence)
                            .tags(verified ? List.of("agent", "verified") : List.of("agent"));
                    String parameter = ToolArgs.text(args, "parameter", 200, false);
                    if (!parameter.isBlank()) builder.param(parameter);
                    int cwe = ToolArgs.integer(args, "cwe", 0, 0, 9999);
                    if (cwe > 0) builder.cwe(cwe);
                    if (proof != null) builder.request(proof.request()).response(proof.response());
                    Issue issue = builder.build();
                    issue.setSource("Agent");
                    boolean added = context.addIssue(issue);
                    if (!added) note = (note.isEmpty() ? "" : note + " ") + "An equivalent finding already exists; its locations were updated.";
                    return "{\"created\":" + added + ",\"verified\":" + verified + ",\"confidence\":"
                            + quote(confidence.label()) + ",\"title\":" + quote(title)
                            + (note.isEmpty() ? "" : ",\"note\":" + quote(note)) + "}";
                });
    }

    private static boolean quoted(LogEntry entry, String quote) {
        String needle = quote.strip();
        if (needle.isEmpty()) return false;
        HttpMessage response = entry.response();
        if (response != null) {
            HttpMessage copy = response.copy();
            try { HttpClient.unpack(copy); } catch (RuntimeException | LinkageError ignored) { }
            if (new String(copy.raw(), StandardCharsets.UTF_8).contains(needle)) return true;
        }
        HttpMessage request = entry.request();
        return request != null && new String(request.raw(), StandardCharsets.UTF_8).contains(needle);
    }

    private static AgentTool addNoteTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"number\":{\"type\":\"integer\",\"minimum\":1},"
                + "\"note\":{\"type\":\"string\",\"maxLength\":1000}},"
                + "\"required\":[\"number\",\"note\"],\"additionalProperties\":false}";
        return new AgentTool("add_note", "Add history note",
                "Sets the note on a history entry so the operator can find what you saw. Changes the project.",
                Effect.MODIFY, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("number", "note"));
                    int number = ToolArgs.integer(args, "number", -1, 1, Integer.MAX_VALUE);
                    String note = ToolArgs.text(args, "note", 1000, true);
                    LogEntry entry = entry(context, number);
                    entry.setNotes(note);
                    context.store().updated(entry);
                    return "{\"number\":" + number + ",\"noted\":true}";
                });
    }

    private static AgentTool sendToRepeaterTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"number\":{\"type\":\"integer\",\"minimum\":1}},"
                + "\"required\":[\"number\"],\"additionalProperties\":false}";
        return new AgentTool("send_to_repeater", "Send to Repeater",
                "Opens a history entry in a new Repeater tab so the operator can continue by hand. Does not send anything.",
                Effect.MODIFY, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("number"));
                    int number = ToolArgs.integer(args, "number", -1, 1, Integer.MAX_VALUE);
                    if (!context.hasSink("repeater")) throw new IOException("Repeater is not available.");
                    LogEntry entry = entry(context, number);
                    context.sendTo("repeater", entry.service(), entry.request(), entry.response(), "Agent #" + number);
                    return "{\"number\":" + number + ",\"sent\":true}";
                });
    }

    private static AgentTool compareMessagesTool(SuiteContext context) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"a\":{\"type\":\"integer\",\"minimum\":1},\"b\":{\"type\":\"integer\",\"minimum\":1},"
                + "\"part\":{\"type\":\"string\",\"enum\":[\"response\",\"request\"]}},"
                + "\"required\":[\"a\",\"b\"],\"additionalProperties\":false}";
        return new AgentTool("compare_messages", "Compare messages",
                "Compares two history entries: status, length, header changes and the first differing body lines.",
                Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("a", "b", "part"));
                    int a = ToolArgs.integer(args, "a", -1, 1, Integer.MAX_VALUE);
                    int b = ToolArgs.integer(args, "b", -1, 1, Integer.MAX_VALUE);
                    boolean request = "request".equals(ToolArgs.text(args, "part", 10, false));
                    HttpMessage left = request ? entry(context, a).request() : entry(context, a).response();
                    HttpMessage right = request ? entry(context, b).request() : entry(context, b).response();
                    if (left == null || right == null) {
                        throw new IllegalArgumentException("One of the entries has no " + (request ? "request" : "response") + ".");
                    }
                    left = left.copy();
                    right = right.copy();
                    if (!request) {
                        try {
                            HttpClient.unpack(left);
                            HttpClient.unpack(right);
                        } catch (RuntimeException | LinkageError ignored) { }
                    }
                    Map<String, String> leftHeaders = headerMap(left);
                    Map<String, String> rightHeaders = headerMap(right);
                    StringBuilder changes = new StringBuilder();
                    int count = 0;
                    Set<String> names = new LinkedHashSet<>(leftHeaders.keySet());
                    names.addAll(rightHeaders.keySet());
                    for (String name : names) {
                        String x = leftHeaders.get(name);
                        String y = rightHeaders.get(name);
                        if (java.util.Objects.equals(x, y)) continue;
                        if (count++ >= 30) break;
                        if (changes.length() > 0) changes.append(',');
                        changes.append("{\"header\":").append(quote(name)).append(",\"a\":").append(x == null ? "null" : quote(clip(x, 200)))
                                .append(",\"b\":").append(y == null ? "null" : quote(clip(y, 200))).append('}');
                    }
                    String[] x = left.bodyText().split("\\R", -1);
                    String[] y = right.bodyText().split("\\R", -1);
                    StringBuilder lines = new StringBuilder();
                    int differing = lineDiff(x, y, lines);
                    return "{\"a\":{\"status\":" + (request ? 0 : left.statusCode()) + ",\"bytes\":" + left.length()
                            + "},\"b\":{\"status\":" + (request ? 0 : right.statusCode()) + ",\"bytes\":" + right.length()
                            + "},\"identicalBody\":" + java.util.Arrays.equals(left.body(), right.body())
                            + ",\"headerChanges\":[" + changes + "],\"differingLines\":" + differing
                            + ",\"lines\":[" + lines + "]}";
                });
    }

    private static Map<String, String> headerMap(HttpMessage message) {
        Map<String, String> out = new LinkedHashMap<>();
        List<String> lines = message.headerLines();
        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i);
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String name = line.substring(0, colon).strip().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).strip();
            out.merge(name, value, (old, add) -> old + ", " + add);
        }
        return out;
    }

    private static int lineDiff(String[] a, String[] b, StringBuilder out) {
        int max = 2000;
        int n = Math.min(a.length, max);
        int m = Math.min(b.length, max);
        int[][] table = new int[n + 1][m + 1];
        for (int i = n - 1; i >= 0; i--) {
            for (int j = m - 1; j >= 0; j--) {
                table[i][j] = a[i].equals(b[j]) ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
            }
        }
        int i = 0;
        int j = 0;
        int differing = 0;
        int shown = 0;
        while (i < n || j < m) {
            if (i < n && j < m && a[i].equals(b[j])) {
                i++;
                j++;
                continue;
            }
            boolean removed = j >= m || i < n && table[i + 1][j] >= table[i][j + 1];
            String line = removed ? a[i++] : b[j++];
            differing++;
            if (shown < 30) {
                if (shown++ > 0) out.append(',');
                out.append(quote((removed ? "- " : "+ ") + clip(line, 240)));
            }
        }
        if (a.length > max || b.length > max) {
            if (shown > 0) out.append(',');
            out.append(quote("... comparison stopped after " + max + " lines"));
        }
        return differing;
    }

    private static AgentTool alertsTool(SuiteContext context) {
        return new AgentTool("get_alerts", "Recent alerts",
                "Lists the most recent suite alerts, such as failed requests and tool warnings. Takes no arguments.",
                Effect.READ, NO_ARGUMENTS, args -> {
                    ToolArgs.noUnknown(args, Set.of());
                    List<Alert> alerts = context.alerts();
                    StringBuilder rows = new StringBuilder();
                    int start = Math.max(0, alerts.size() - 30);
                    for (int i = alerts.size() - 1; i >= start; i--) {
                        Alert alert = alerts.get(i);
                        if (i < alerts.size() - 1) rows.append(',');
                        rows.append("{\"time\":").append(quote(alert.time.toInstant().toString()))
                                .append(",\"tool\":").append(quote(alert.tool))
                                .append(",\"message\":").append(quote(clip(alert.message, 300)))
                                .append(",\"repeats\":").append(alert.repeats).append('}');
                    }
                    return "{\"alerts\":[" + rows + "]}";
                });
    }

    private static AgentTool attachmentTool(Attachments attachments) {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"id\":{\"type\":\"integer\",\"minimum\":1},"
                + "\"maxBodyChars\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":" + MAX_BODY_CHARS + "}},"
                + "\"required\":[\"id\"],\"additionalProperties\":false}";
        return new AgentTool("get_attachment", "Get attached message",
                "Returns a request and response the operator attached to the task with Send to Agent.",
                Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("id", "maxBodyChars"));
                    int id = ToolArgs.integer(args, "id", -1, 1, Integer.MAX_VALUE);
                    int maxBody = ToolArgs.integer(args, "maxBodyChars", 4000, 0, MAX_BODY_CHARS);
                    Attachments.Item item = attachments.get(id);
                    if (item == null) throw new IllegalArgumentException("No attachment has id " + id + ".");
                    return "{\"id\":" + id + ",\"service\":" + quote(item.service().url())
                            + ",\"caption\":" + quote(item.caption())
                            + ",\"request\":" + (item.request() == null ? "null" : render(item.request(), maxBody, false))
                            + ",\"response\":" + (item.response() == null ? "null" : render(item.response(), maxBody, true)) + "}";
                });
    }

    private static AgentTool codecTool() {
        String schema = "{\"type\":\"object\",\"properties\":{"
                + "\"operation\":{\"type\":\"string\",\"enum\":[\"url_encode\",\"url_decode\",\"base64_encode\",\"base64_decode\","
                + "\"hex_encode\",\"hex_decode\",\"html_encode\",\"html_decode\",\"sha256\",\"sha1\",\"md5\",\"jwt_decode\"]},"
                + "\"input\":{\"type\":\"string\",\"maxLength\":8000}},"
                + "\"required\":[\"operation\",\"input\"],\"additionalProperties\":false}";
        return new AgentTool("encode_decode", "Encode or decode",
                "Encodes, decodes or hashes text locally: URL, Base64, hex, HTML entities, SHA-256, SHA-1, MD5, and JWT decoding.",
                Effect.READ, schema, args -> {
                    ToolArgs.noUnknown(args, Set.of("operation", "input"));
                    String operation = ToolArgs.text(args, "operation", 20, true);
                    String input = ToolArgs.text(args, "input", 8000, true);
                    String output = switch (operation) {
                        case "url_encode" -> java.net.URLEncoder.encode(input, StandardCharsets.UTF_8);
                        case "url_decode" -> java.net.URLDecoder.decode(input, StandardCharsets.UTF_8);
                        case "base64_encode" -> Base64.getEncoder().encodeToString(input.getBytes(StandardCharsets.UTF_8));
                        case "base64_decode" -> new String(decodeBase64(input), StandardCharsets.UTF_8);
                        case "hex_encode" -> HexFormat.of().formatHex(input.getBytes(StandardCharsets.UTF_8));
                        case "hex_decode" -> new String(HexFormat.of().parseHex(input.strip()), StandardCharsets.UTF_8);
                        case "html_encode" -> htmlEncode(input);
                        case "html_decode" -> htmlDecode(input);
                        case "sha256" -> digest("SHA-256", input);
                        case "sha1" -> digest("SHA-1", input);
                        case "md5" -> digest("MD5", input);
                        case "jwt_decode" -> jwt(input);
                        default -> throw new IllegalArgumentException("Unknown operation.");
                    };
                    return "{\"operation\":" + quote(operation) + ",\"output\":" + quote(output) + "}";
                });
    }

    private static byte[] decodeBase64(String input) {
        String text = input.strip();
        if (text.indexOf('-') >= 0 || text.indexOf('_') >= 0) return Base64.getUrlDecoder().decode(text);
        return Base64.getMimeDecoder().decode(text);
    }

    private static String digest(String algorithm, String input) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalArgumentException("Hash not available.");
        }
    }

    private static String jwt(String input) {
        String[] parts = input.strip().split("\\.");
        if (parts.length < 2) throw new IllegalArgumentException("A JWT has at least a header and a payload.");
        return "header: " + new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8)
                + "\npayload: " + new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
                + "\nsignature present: " + (parts.length > 2 && !parts[2].isEmpty());
    }

    private static String htmlEncode(String input) {
        StringBuilder out = new StringBuilder();
        for (char c : input.toCharArray()) {
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }

    private static String htmlDecode(String input) {
        String text = input.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
                .replace("&#39;", "'").replace("&apos;", "'");
        Matcher matcher = Pattern.compile("&#(x?)([0-9a-fA-F]{1,6});").matcher(text);
        StringBuilder out = new StringBuilder();
        while (matcher.find()) {
            String replacement = matcher.group();
            try {
                int code = Integer.parseInt(matcher.group(2), matcher.group(1).isEmpty() ? 10 : 16);
                if (Character.isValidCodePoint(code)) replacement = new String(Character.toChars(code));
            } catch (NumberFormatException ignored) { }
            matcher.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(out);
        return out.toString().replace("&amp;", "&");
    }

    private static String clip(String text, int max) {
        if (text == null) return "";
        String value = text.strip();
        return value.length() <= max ? value : value.substring(0, max) + "...";
    }
}
