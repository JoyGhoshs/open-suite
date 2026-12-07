package opensuite.core;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import opensuite.spider.Cdp.JsonValue;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.function.Supplier;

public final class TriageMcpHttpServer implements AutoCloseable {
    private static final int MAX_BODY_BYTES = 64 * 1024;
    private static final int MAX_SESSIONS = 32;
    private static final long SESSION_IDLE_MILLIS = 60 * 60 * 1000L;
    private static final String PATH = "/mcp";

    private static final class Session {
        private final TriageMcp protocol;
        private final String version;
        private volatile long lastSeen = System.currentTimeMillis();
        Session(TriageMcp protocol, String version) { this.protocol = protocol; this.version = version; }
        TriageMcp protocol() { lastSeen = System.currentTimeMillis(); return protocol; }
        String version() { return version; }
        boolean expired(long now) { return now - lastSeen > SESSION_IDLE_MILLIS; }
    }

    private final HttpServer server;
    private final java.util.concurrent.ExecutorService executor;
    private final String token;
    private final ToolSet tools;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();

    public TriageMcpHttpServer(Supplier<TriageSummary> summary) throws IOException {
        this(TriageMcp.summaryTools(summary));
    }

    public TriageMcpHttpServer(ToolSet tools) throws IOException {
        this(tools, 0);
    }

    public TriageMcpHttpServer(ToolSet tools, int port) throws IOException {
        this.tools = tools;
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);
        token = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), Math.max(0, Math.min(port, 65535))), 16);
        ThreadFactory factory = task -> {
            Thread thread = new Thread(task, "mcp-http");
            thread.setDaemon(true);
            return thread;
        };
        executor = Executors.newFixedThreadPool(8, factory);
        server.setExecutor(executor);
        server.createContext(PATH, this::handle);
    }

    public synchronized void start() { server.start(); }
    public int port() { return server.getAddress().getPort(); }
    public String endpoint() { return "http://127.0.0.1:" + port() + PATH; }
    public String token() { return token; }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            if (!PATH.equals(exchange.getRequestURI().getPath())) { send(exchange, 404, ""); return; }
            if (!validOrigin(exchange)) { send(exchange, 403, ""); return; }
            if (!authorized(exchange)) { exchange.getResponseHeaders().set("WWW-Authenticate", "Bearer"); send(exchange, 401, ""); return; }
            if ("DELETE".equals(exchange.getRequestMethod())) { deleteSession(exchange); return; }
            if (!"POST".equals(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Allow", "POST, DELETE");
                send(exchange, 405, "");
                return;
            }
            if (!acceptsMcp(exchange)) { send(exchange, 406, ""); return; }
            String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
            if (contentType == null || !contentType.toLowerCase(java.util.Locale.ROOT).startsWith("application/json")) {
                send(exchange, 415, "");
                return;
            }
            byte[] bytes = exchange.getRequestBody().readNBytes(MAX_BODY_BYTES + 1);
            if (bytes.length > MAX_BODY_BYTES) { send(exchange, 413, ""); return; }
            JsonValue request;
            try {
                request = JsonValue.parseStrict(StandardCharsets.UTF_8.newDecoder()
                        .decode(java.nio.ByteBuffer.wrap(bytes)).toString());
                if (!request.isObject()) throw new IllegalArgumentException();
            } catch (Exception e) { send(exchange, 400, ""); return; }
            JsonValue methodValue = request.get("method");
            String method = methodValue != null && methodValue.isString() ? methodValue.asString() : null;
            if (method == null) { send(exchange, 400, ""); return; }
            String sessionId = exchange.getRequestHeaders().getFirst("MCP-Session-Id");
            if ("initialize".equals(method)) {
                if (sessionId != null) { send(exchange, 400, ""); return; }
                initialize(exchange, request);
                return;
            }
            if (sessionId == null) { send(exchange, 400, ""); return; }
            Session session = sessions.get(sessionId);
            if (session == null || session.expired(System.currentTimeMillis())) {
                if (session != null) sessions.remove(sessionId, session);
                send(exchange, 404, "");
                return;
            }
            String version = exchange.getRequestHeaders().getFirst("MCP-Protocol-Version");
            if (!session.version().equals(version)) { send(exchange, 400, ""); return; }
            String response = session.protocol().handleRequest(request);
            if (response == null) send(exchange, 202, "");
            else json(exchange, 200, response);
        } catch (IOException ignored) {
        } catch (RuntimeException e) {
            try { send(exchange, 400, ""); } catch (IOException ignored) { }
        }
    }

    private synchronized void initialize(HttpExchange exchange, JsonValue request) throws IOException {
        long now = System.currentTimeMillis();
        sessions.entrySet().removeIf(entry -> entry.getValue().expired(now));
        if (sessions.size() >= MAX_SESSIONS) { send(exchange, 503, ""); return; }
        TriageMcp protocol = TriageMcp.session(tools);
        String response = protocol.handleRequest(request);
        if (response == null) { send(exchange, 400, ""); return; }
        JsonValue result = JsonValue.parseStrict(response);
        JsonValue error = result.get("error");
        if (error != null) { json(exchange, 400, response); return; }
        String version = result.get("result").get("protocolVersion").asString();
        String sessionId = UUID.randomUUID().toString();
        sessions.put(sessionId, new Session(protocol, version));
        exchange.getResponseHeaders().set("MCP-Session-Id", sessionId);
        json(exchange, 200, response);
    }

    private void deleteSession(HttpExchange exchange) throws IOException {
        String sessionId = exchange.getRequestHeaders().getFirst("MCP-Session-Id");
        String version = exchange.getRequestHeaders().getFirst("MCP-Protocol-Version");
        Session session = sessionId == null ? null : sessions.get(sessionId);
        if (session == null || !session.version().equals(version)) { send(exchange, 404, ""); return; }
        sessions.remove(sessionId, session);
        send(exchange, 204, "");
    }

    private boolean authorized(HttpExchange exchange) {
        String value = exchange.getRequestHeaders().getFirst("Authorization");
        if (value == null || !value.startsWith("Bearer ")) return false;
        return MessageDigest.isEqual(token.getBytes(StandardCharsets.UTF_8),
                value.substring(7).getBytes(StandardCharsets.UTF_8));
    }

    private boolean validOrigin(HttpExchange exchange) {
        String host = exchange.getRequestHeaders().getFirst("Host");
        if (host == null || !(host.equalsIgnoreCase("127.0.0.1:" + port())
                || host.equalsIgnoreCase("localhost:" + port()))) return false;
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        if (origin == null) return true;
        try {
            URI uri = URI.create(origin);
            String originHost = uri.getHost();
            return "http".equalsIgnoreCase(uri.getScheme()) && originHost != null
                    && (originHost.equalsIgnoreCase("127.0.0.1") || originHost.equalsIgnoreCase("localhost")
                    || originHost.equals("[::1]")) && uri.getRawUserInfo() == null;
        } catch (IllegalArgumentException e) { return false; }
    }

    private static boolean acceptsMcp(HttpExchange exchange) {
        String accept = exchange.getRequestHeaders().getFirst("Accept");
        return accept != null && accept.contains("application/json") && accept.contains("text/event-stream");
    }

    private static void json(HttpExchange exchange, int status, String body) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        send(exchange, status, body);
    }

    private static void send(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        if (status == 204 || bytes.length == 0) { exchange.sendResponseHeaders(status, -1); return; }
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    @Override public void close() {
        sessions.clear();
        server.stop(0);
        executor.shutdownNow();
    }
}
