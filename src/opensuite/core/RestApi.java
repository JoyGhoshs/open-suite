package opensuite.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import opensuite.spider.Cdp;

/**
 * The REST API of Settings &gt; Suite &gt; REST API: other tools start scans,
 * follow their progress and read issues and traffic over HTTP.
 *
 * Paths are {@code /v0.1/...}, or {@code /<api key>/v0.1/...} when keys are
 * required. The service only ever listens on the address in the service URL,
 * which is the loopback address unless changed, and it has no access beyond
 * what the endpoints below give.
 *
 * Requests use HTTP/1.x with headers up to 64 KiB and an optional UTF-8 body
 * up to 1 MiB framed by a single Content-Length. Transfer-Encoding is not supported.
 * History includes an X-Next-Before header when another page is available. Pass
 * that value as before on the next request; an evicted cursor returns 410 Gone.
 *
 * <pre>
 * GET  /v0.1/                                   this list of endpoints
 * GET  /v0.1/knowledge_base/issue_definitions   every kind of issue reported so far
 * POST /v0.1/scan                               {"urls": ["http://..."], "audit": true}; 201 with the task id in Location
 * GET  /v0.1/scan/{task id}                     the scan's status, counts and the issues found on its hosts
 * GET  /v0.1/issues                             every issue in the project
 * GET  /v0.1/history?limit=N&before=ID          a page of history (default 100, maximum 500)
 * </pre>
 */
public final class RestApi {

    public static final String RUNNING = "rest.running", URL = "rest.url", NO_KEY = "rest.noKey", KEYS = "rest.keys";
    public static final String DEFAULT_URL = "http://127.0.0.1:1337";

    /** The most entries one history page may hold, however large a limit is asked for. */
    static final int MAX_PAGE = 500;
    /** The most URLs one scan request may launch, so a single call cannot flood the scanner. */
    static final int MAX_URLS = 100;
    private static final int MAX_HEADER_BYTES = 64 * 1024;
    private static final int MAX_BODY_BYTES = 1024 * 1024;

    /** A response: the status line, the JSON body, and any headers beyond the fixed ones. */
    record Response(String status, String body, Map<String, String> headers) {
        Response(String status, String body) { this(status, body, Map.of()); }
    }
    private final SuiteContext ctx;
    private volatile ServerSocket server;
    private volatile String boundTo = "";
    private volatile String problem = "";

    /** The scans started here: the URLs asked for, the tasks created for them, and when they began. */
    private record Started(List<String> urls, List<Integer> tasks, long at) {}
    private final Map<Integer, Started> scans = new ConcurrentHashMap<>();
    private final AtomicInteger nextScan = new AtomicInteger(1);

    public RestApi(SuiteContext ctx) {
        this.ctx = ctx;
        ctx.settings().addListener(key -> { if (key != null && (key.equals(RUNNING) || key.equals(URL))) sync(); });
    }

    /** Why the service is not running although asked to, or empty. */
    public String problem() { return problem; }
    public boolean running() { return server != null; }

    /** Start, stop or move the service so that it is as the settings say. */
    public synchronized void sync() {
        boolean want = ctx.settings().getBool(RUNNING, false);
        String url = ctx.settings().get(URL, DEFAULT_URL);
        if (server != null && (!want || !url.equals(boundTo))) {
            try { server.close(); } catch (IOException ignored) { }
            server = null;
        }
        problem = "";
        if (!want || server != null) return;
        try {
            URI u = URI.create(url.trim());
            int port = u.getPort() < 0 ? 1337 : u.getPort();
            ServerSocket s = new ServerSocket(port, 50, InetAddress.getByName(u.getHost() == null ? "127.0.0.1" : u.getHost()));
            server = s;
            boundTo = url;
            Thread t = new Thread(() -> accept(s), "rest-api");
            t.setDaemon(true);
            t.start();
            ctx.alert("rest api", "listening on " + url);
        } catch (Exception e) {
            problem = String.valueOf(e.getMessage());
            ctx.alert("rest api", "could not listen on " + url + ": " + e.getMessage());
        }
    }

    /** The port the service is listening on, or -1; a service URL with port 0 gets one from the system. */
    public int port() { ServerSocket s = server; return s == null ? -1 : s.getLocalPort(); }

    private void accept(ServerSocket s) {
        while (!s.isClosed()) {
            try {
                Socket c = s.accept();
                Thread t = new Thread(() -> serve(c), "rest-api-request");
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                return;
            }
        }
    }

    private void serve(Socket c) {
        try (c) {
            c.setSoTimeout(15_000);
            Response answer = readRequest(new BufferedInputStream(c.getInputStream()));
            byte[] out = answer.body().getBytes(StandardCharsets.UTF_8);
            StringBuilder h = new StringBuilder("HTTP/1.1 ").append(answer.status()).append("\r\n")
                    .append("Content-Type: application/json; charset=utf-8\r\n")
                    .append("Content-Length: ").append(out.length).append("\r\n")
                    .append("X-Content-Type-Options: nosniff\r\n")
                    .append("Connection: close\r\n");
            for (Map.Entry<String, String> header : answer.headers().entrySet()) {
                h.append(header.getKey()).append(": ").append(header.getValue()).append("\r\n");
            }
            OutputStream os = c.getOutputStream();
            os.write(h.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1));
            os.write(out);
            os.flush();
        } catch (Exception e) {
            Debug.error("rest api request failed", e);
        }
    }

    Response readRequest(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int state = 0;
        while (state < 4) {
            if (head.size() == MAX_HEADER_BYTES) return error("431 Request Header Fields Too Large", "Request headers are too large.");
            int b = in.read();
            if (b < 0) return error("400 Bad Request", "Incomplete request headers.");
            head.write(b);
            state = switch (b) {
                case '\r' -> state == 2 ? 3 : 1;
                case '\n' -> state == 1 || state == 3 ? state + 1 : 0;
                default -> 0;
            };
        }

        String[] lines = head.toString(StandardCharsets.ISO_8859_1).split("\r\n");
        if (lines.length == 0 || !lines[0].matches("[A-Za-z]+ /[^\\x00-\\x20\\x7f]* HTTP/1\\.[01]")) {
            return error("400 Bad Request", "Invalid request line.");
        }
        int length = 0;
        boolean lengthGiven = false;
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0 || !line.substring(0, colon).matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")) {
                return error("400 Bad Request", "Invalid request header.");
            }
            String name = line.substring(0, colon);
            String value = line.substring(colon + 1);
            if (value.chars().anyMatch(ch -> (ch < 32 && ch != '\t') || ch == 127)) {
                return error("400 Bad Request", "Invalid request header value.");
            }
            if (name.equalsIgnoreCase("Transfer-Encoding")) {
                return error("400 Bad Request", "Transfer-Encoding is not supported.");
            }
            if (name.equalsIgnoreCase("Content-Length")) {
                value = value.trim();
                if (lengthGiven || !value.matches("[0-9]+")) {
                    return error("400 Bad Request", "Invalid Content-Length.");
                }
                lengthGiven = true;
                for (int j = 0; j < value.length(); j++) {
                    length = length * 10 + (value.charAt(j) - '0');
                    if (length > MAX_BODY_BYTES) return error("413 Content Too Large", "Request body is too large.");
                }
            }
        }
        byte[] body = in.readNBytes(length);
        if (body.length != length) return error("400 Bad Request", "Incomplete request body.");
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(body)).toString();
        } catch (java.nio.charset.CharacterCodingException e) {
            return error("400 Bad Request", "The request body must be UTF-8.");
        }
        String[] requestLine = lines[0].split(" ");
        return handle(requestLine[0], requestLine[1], text);
    }

    /** Answer one request, with the status line, the JSON body and any headers it needs. */
    Response handle(String method, String target, String body) {
        String path = target == null ? "/" : target;
        String query = "";
        int q = path.indexOf('?');
        if (q >= 0) { query = path.substring(q + 1); path = path.substring(0, q); }
        List<String> parts = new ArrayList<>();
        for (String p : path.split("/")) if (!p.isEmpty()) parts.add(p);

        boolean open = ctx.settings().getBool(NO_KEY, false);
        if (!parts.isEmpty() && !parts.get(0).equals("v0.1")) {
            if (!open && !validKey(parts.get(0))) return error("401 Unauthorized", "The API key is not valid.");
            parts.remove(0);
        } else if (!open) {
            return error("401 Unauthorized", "An API key is required: /<api key>/v0.1/...");
        }
        if (parts.isEmpty() || !parts.get(0).equals("v0.1")) return error("404 Not Found", "Unknown path. The API is under /v0.1/.");
        parts.remove(0);
        String what = String.join("/", parts);
        boolean get = "GET".equalsIgnoreCase(method), post = "POST".equalsIgnoreCase(method);

        if (what.isEmpty()) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            return ok("{\"version\":\"0.1\",\"endpoints\":["
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/knowledge_base/issue_definitions\"},"
                    + "{\"method\":\"POST\",\"path\":\"/v0.1/scan\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/scan/{task_id}\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/issues\"},"
                    + "{\"method\":\"GET\",\"path\":\"/v0.1/history\"}]}");
        }
        if (what.equals("knowledge_base/issue_definitions")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            Map<String, Issue> kinds = new LinkedHashMap<>();
            for (Issue i : ctx.issues()) kinds.putIfAbsent(i.title(), i);
            StringBuilder sb = new StringBuilder("[");
            for (Issue i : kinds.values()) {
                if (sb.length() > 1) sb.append(',');
                sb.append("{\"name\":").append(str(i.title())).append(",\"issue_type_id\":").append(i.moduleId())
                  .append(",\"description\":").append(str(i.background())).append(",\"remediation\":").append(str(i.remediation()))
                  .append(",\"references\":").append(str(i.references())).append('}');
            }
            return ok(sb.append(']').toString());
        }
        if (what.equals("issues")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            return ok(issues(ctx.issues()));
        }
        if (what.equals("history")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            return history(query);
        }
        if (what.equals("scan")) {
            if (!post) return error("405 Method Not Allowed", "Use POST.");
            Cdp.JsonValue doc;
            try {
                doc = Cdp.JsonValue.parseStrict(body);
            } catch (RuntimeException e) {
                return error("400 Bad Request", "The body is not valid JSON.");
            }
            if (!doc.isObject()) return error("400 Bad Request", "The body must be a JSON object.");
            Cdp.JsonValue asked = doc.get("urls");
            if (asked == null || !asked.isArray()) {
                return error("400 Bad Request", "Specify the URLs to scan: {\"urls\": [\"http://example.test/\"]}");
            }
            List<String> urls = new ArrayList<>();
            for (Cdp.JsonValue v : asked.asArray()) {
                if (!v.isString()) return error("400 Bad Request", "Every entry of urls must be a string.");
                urls.add(v.asString());
            }
            if (urls.isEmpty()) return error("400 Bad Request", "Specify the URLs to scan: {\"urls\": [\"http://example.test/\"]}");
            if (urls.size() > MAX_URLS) return error("400 Bad Request", "At most " + MAX_URLS + " URLs may be scanned at once.");
            for (String u : urls) {
                String l = u.toLowerCase(Locale.ROOT);
                if (!(l.startsWith("http://") || l.startsWith("https://"))) return error("400 Bad Request", "Not an http or https URL: " + u);
            }
            Cdp.JsonValue auditValue = doc.get("audit");
            if (auditValue != null && !auditValue.isBoolean() && !auditValue.isNull()) {
                return error("400 Bad Request", "audit is true or false.");
            }
            boolean audit = auditValue == null || auditValue.asBoolean();
            if (!ctx.canScan()) return error("503 Service Unavailable", "The scanner is not ready yet.");
            List<Integer> created = new ArrayList<>();
            int id = nextScan.getAndIncrement();
            scans.put(id, new Started(urls, created, System.currentTimeMillis()));
            for (String u : urls) {
                ScanTask t = ctx.launchScan(u, audit);
                if (t != null) created.add(t.number);
            }
            return new Response("201 Created", "{\"task_id\":" + id + "}", Map.of("Location", String.valueOf(id)));
        }
        if (parts.size() == 2 && parts.get(0).equals("scan")) {
            if (!get) return error("405 Method Not Allowed", "Use GET.");
            Started st;
            try { st = scans.get(Integer.parseInt(parts.get(1))); } catch (NumberFormatException e) { st = null; }
            if (st == null) return error("404 Not Found", "No scan matches that task ID.");
            int requests = 0, total = 0, done = 0;
            boolean running = false, paused = false;
            String failure = "";
            StringBuilder mine = new StringBuilder();
            for (ScanTask t : ctx.tasks()) {
                if (!st.tasks().contains(t.number)) continue;
                if (mine.length() > 0) mine.append(',');
                mine.append(t.number);
                requests += t.requests(); total += t.itemsTotal(); done += t.itemsDone();
                running |= t.state() == ScanTask.State.RUNNING;
                paused |= t.state() == ScanTask.State.PAUSED;
                if (failure.isEmpty()) failure = t.failure();
            }
            String status = st.tasks().isEmpty() ? "initializing"
                    : running ? "running" : paused ? "paused" : failure.isEmpty() ? "succeeded" : "failed";
            List<Issue> found = new ArrayList<>();
            for (Issue i : ctx.issues()) {
                if (i.time() < st.at()) continue;
                for (String u : st.urls()) {
                    try { if (URI.create(u).getHost().equalsIgnoreCase(i.host())) { found.add(i); break; } } catch (Exception ignored) { }
                }
            }
            return ok("{\"task_id\":" + parts.get(1) + ",\"scan_status\":" + str(status)
                    + (failure.isEmpty() ? "" : ",\"scan_error\":" + str(failure))
                    + ",\"scan_tasks\":[" + mine + "]"
                    + ",\"scan_metrics\":{\"audit_requests_made\":" + requests + ",\"audit_queue_items_completed\":" + done
                    + ",\"audit_queue_items_waiting\":" + Math.max(0, total - done) + ",\"issue_events\":" + found.size() + "}"
                    + ",\"issue_events\":" + issues(found) + "}");
        }
        return error("404 Not Found", "Unknown path. GET /v0.1/ lists the endpoints.");
    }

    private Response history(String query) {
        int limit = 100;
        Integer before = null;
        boolean limitGiven = false;
        for (String param : query.isEmpty() ? new String[0] : query.split("&")) {
            int eq = param.indexOf('=');
            String name = eq < 0 ? param : param.substring(0, eq);
            String value = eq < 0 ? "" : param.substring(eq + 1);
            boolean isLimit = name.equals("limit"), isBefore = name.equals("before");
            if (!isLimit && !isBefore) continue;
            int n;
            try {
                if (!value.matches("[0-9]+")) throw new NumberFormatException();
                n = Integer.parseInt(value);
                if (n <= 0) throw new NumberFormatException();
            } catch (NumberFormatException e) {
                return error("400 Bad Request", name + " must be a positive 32-bit whole number.");
            }
            if (isLimit) {
                if (limitGiven) return error("400 Bad Request", "limit is given more than once.");
                limitGiven = true;
                limit = Math.min(n, MAX_PAGE);
            } else {
                if (before != null) return error("400 Bad Request", "before is given more than once.");
                before = n;
            }
        }

        MessageStore.HistoryPage page = ctx.store().recentPage(limit, before);
        if (page == null) return error("410 Gone", "That history entry is no longer held. Ask again without before.");
        StringBuilder sb = new StringBuilder("[");
        for (LogEntry e : page.entries()) {
            if (sb.length() > 1) sb.append(',');
            sb.append("{\"id\":").append(e.number()).append(",\"tool\":").append(str(e.tool()))
              .append(",\"url\":").append(str(e.url()))
              .append(",\"method\":").append(str(e.method()))
              .append(",\"status\":").append(e.status())
              .append(",\"length\":").append(e.responseLen())
              .append(",\"time\":").append(e.time() == null ? 0 : e.time().getTime()).append('}');
        }
        String json = sb.append(']').toString();
        if (page.nextBefore() == null) return ok(json);
        return new Response("200 OK", json, Map.of("X-Next-Before", page.nextBefore().toString()));
    }

    private static String issues(List<Issue> list) {
        StringBuilder sb = new StringBuilder("[");
        for (Issue i : list) {
            if (sb.length() > 1) sb.append(',');
            sb.append("{\"name\":").append(str(i.title())).append(",\"severity\":").append(str(i.severity().label().toLowerCase(Locale.ROOT)))
              .append(",\"confidence\":").append(str(i.confidence().label().toLowerCase(Locale.ROOT)))
              .append(",\"origin\":").append(str(i.service() == null ? "" : i.service().url())).append(",\"path\":").append(str(i.path()))
              .append(",\"parameter\":").append(str(i.param())).append(",\"description\":").append(str(i.detail()))
              .append(",\"evidence\":").append(str(i.evidence())).append('}');
        }
        return sb.append(']').toString();
    }

    private static Response ok(String json) { return new Response("200 OK", json); }
    private static Response error(String status, String message) { return new Response(status, "{\"error\":" + str(message) + "}"); }

    static String str(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            switch (ch) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> { if (ch < 0x20) sb.append(String.format("\\u%04x", (int) ch)); else sb.append(ch); }
            }
        }
        return sb.append('"').toString();
    }

    // ---- keys ----

    /** A new API key: 32 random characters. Only its hash is kept. */
    public static String newKey() {
        byte[] raw = new byte[24];
        new java.security.SecureRandom().nextBytes(raw);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    public static String hash(String key) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte x : d) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** Rows of the key table are: enabled, name, created, hash of the key. */
    private boolean validKey(String key) {
        byte[] want = hash(key).getBytes(StandardCharsets.UTF_8);
        boolean valid = false;
        for (String line : ctx.settings().get(KEYS, "").split("\n")) {
            String[] cells = line.split("\t", -1);
            if (cells.length < 4 || "false".equals(cells[0])) continue;
            // Compared in constant time, and every row is compared, so timing tells nothing about a key.
            valid |= MessageDigest.isEqual(want, cells[3].getBytes(StandardCharsets.UTF_8));
        }
        return valid;
    }
}
