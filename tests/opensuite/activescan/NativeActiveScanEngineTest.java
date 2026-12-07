package opensuite.activescan;

import com.sun.net.httpserver.HttpServer;
import opensuite.core.Bytes;
import opensuite.core.HttpMessage;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Exercises the native active-scan engine end to end against a small local
 * server with deliberately vulnerable-by-design and deliberately safe
 * endpoints, exactly the way a real target would behave: no mocked checks,
 * real requests sent over a real loopback socket.
 */
public final class NativeActiveScanEngineTest {

    public void run() {
        Harness.suite("native active-scan engine");

        Harness.test("reflected XSS is found on an endpoint that echoes unescaped", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/xss?q=hello");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().anyMatch(i -> i.title().contains("cross-site scripting")), "xss reported");
        }));

        Harness.test("the same marker on a safe, HTML-encoding endpoint is not reported", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/safe?q=hello");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().noneMatch(i -> i.title().contains("cross-site scripting")), "no false positive");
        }));

        Harness.test("error-based SQL injection is found on an endpoint that leaks a DB error", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/sqli?id=42");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().anyMatch(i -> i.title().equals("SQL injection")), "sqli reported");
        }));

        Harness.test("a parameter that never reaches SQL is not reported", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/safe?q=42");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().noneMatch(i -> i.title().equals("SQL injection")), "no false positive");
        }));

        Harness.test("a finding carries the request and response that proved it", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/xss?q=hello");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Issue xss = found.stream().filter(i -> i.title().contains("cross-site scripting")).findFirst().orElse(null);
            Expect.notNull(xss, "xss finding present");
            Expect.notNull(xss.request(), "request attached");
            Expect.notNull(xss.response(), "response attached");
            Expect.equal(xss.param(), "q", "the affected parameter is named");
        }));

        Harness.test("error-based SQL injection is found when the value arrives via a header, not a parameter", () -> withServer((service, base) -> {
            HttpMessage req = getWithHeader(service, "/sqli-header", "X-Forwarded-For", "42");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().anyMatch(i -> i.title().equals("SQL injection") && "X-Forwarded-For".equals(i.param())),
                    "sqli reported against the header insertion point");
        }));

        Harness.test("a page that errors on any unusual character in a header is not reported (control probe suppresses it)", () -> withServer((service, base) -> {
            HttpMessage req = getWithHeader(service, "/brittle-header", "X-Forwarded-For", "42");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().noneMatch(i -> i.title().equals("SQL injection")), "no false positive from a brittle, not SQL-specific, handler");
        }));

        Harness.test("boolean-based blind SQL injection is found with no visible error at all", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/blind?id=7");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().anyMatch(i -> i.title().contains("blind")), "blind sqli reported");
        }));

        Harness.test("a parameter whose value never reaches a condition is not reported as blind SQLi", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/safe?q=7");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().noneMatch(i -> i.title().contains("blind")), "no false positive");
        }));

        Harness.test("time-based blind SQL injection is found via a database sleep, with no error and no content difference", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/sleep-sqli?id=1");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().anyMatch(i -> i.title().contains("time-based")), "time-based blind sqli reported");
        }));

        Harness.test("a fast endpoint is never reported as time-based blind SQLi", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/safe?q=1");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().noneMatch(i -> i.title().contains("time-based")), "no false positive");
        }));

        Harness.test("the XSS finding's detail lists exactly which metacharacters individually survive unescaped", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/xss-partial?q=hello");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Issue xss = found.stream().filter(i -> i.title().contains("cross-site scripting")).findFirst().orElse(null);
            Expect.notNull(xss, "xss finding present");
            Expect.isTrue(xss.detail().contains("< >"), "only < and > reported as individually unfiltered");
        }));

        Harness.test("open redirect is found when a redirect-named parameter echoes into Location", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/redirect?url=http://example.com");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().anyMatch(i -> i.title().equals("Open redirection")), "open redirect reported");
        }));

        Harness.test("a parameter whose name is not a known redirect carrier is never tried for open redirect, even if the endpoint would honor it", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/redirect?id=http://example.com");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(found.stream().noneMatch(i -> i.title().equals("Open redirection")), "not tested: id is not a redirect-carrying name");
        }));

        Harness.test("every finding from the native engine is attributed to it, for the Issues table's engine badge", () -> withServer((service, base) -> {
            HttpMessage req = get(service, "/xss?q=hello");
            List<Issue> found = new NativeActiveScanEngine().scan(service, req);
            Expect.isTrue(!found.isEmpty() && found.stream().allMatch(i -> "native".equals(i.engine())), "every native finding says so");
        }));
    }

    private interface Scenario { void run(HttpService service, String base) throws Exception; }

    /** Runs {@code scenario} against a fresh server; wraps a checked failure so call sites stay plain {@link Runnable}s. */
    private static void withServer(Scenario scenario) {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/xss", ex -> {
                String q = query(ex, "q");
                respond(ex, "<html><body>You searched for: " + (q == null ? "" : q) + "</body></html>");
            });
            server.createContext("/safe", ex -> {
                String q = query(ex, "q");
                String escaped = q == null ? "" : q.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
                respond(ex, "<html><body>" + escaped + "</body></html>");
            });
            server.createContext("/sqli", ex -> {
                String id = query(ex, "id");
                if (id != null && id.contains("'")) {
                    respond(ex, "Error: you have an error in your sql syntax near '" + id + "'");
                } else {
                    respond(ex, "<html><body>Item " + (id == null ? "" : id) + "</body></html>");
                }
            });
            server.createContext("/sqli-header", ex -> {
                String xff = ex.getRequestHeaders().getFirst("X-Forwarded-For");
                if (xff != null && xff.contains("'")) {
                    respond(ex, "Error: you have an error in your sql syntax near '" + xff + "'");
                } else {
                    respond(ex, "<html><body>served</body></html>");
                }
            });
            server.createContext("/brittle-header", ex -> {
                String xff = ex.getRequestHeaders().getFirst("X-Forwarded-For");
                if (xff != null && !xff.equals("42")) {
                    // A handler that errors on ANY unexpected input, not specifically on SQL syntax.
                    respond(ex, "Error: you have an error in your sql syntax near '" + xff + "'");
                } else {
                    respond(ex, "<html><body>served</body></html>");
                }
            });
            server.createContext("/blind", ex -> {
                String id = query(ex, "id");
                String v = (id == null ? "" : id).toLowerCase(java.util.Locale.ROOT);
                if (v.contains("and 1=2") || v.contains("and '1'='2")) {
                    respond(ex, "<html><body>No results</body></html>");
                } else if (v.contains("and 1=1") || v.contains("and '1'='1") || v.equals("7")) {
                    respond(ex, "<html><body>Item 7</body></html>");
                } else {
                    respond(ex, "<html><body>No results</body></html>");
                }
            });
            server.createContext("/sleep-sqli", ex -> {
                String id = query(ex, "id");
                String v = (id == null ? "" : id).toLowerCase(java.util.Locale.ROOT);
                if (v.contains("sleep(5)") || v.contains("waitfor delay '0:0:5'") || v.contains("pg_sleep(5)")) {
                    try { Thread.sleep(5000); } catch (InterruptedException ignore) { }
                }
                respond(ex, "<html><body>ok</body></html>");
            });
            server.createContext("/redirect", ex -> {
                String raw = ex.getRequestURI().getRawQuery();
                String location = null;
                if (raw != null) {
                    for (String kv : raw.split("&")) {
                        int eq = kv.indexOf('=');
                        if (eq > 0) {
                            String v = URLDecoder.decode(kv.substring(eq + 1), StandardCharsets.UTF_8);
                            if (v.startsWith("http")) location = v;
                        }
                    }
                }
                if (location != null) {
                    ex.getResponseHeaders().add("Location", location);
                    ex.sendResponseHeaders(302, -1);
                    ex.close();
                } else {
                    respond(ex, "<html><body>no redirect</body></html>");
                }
            });
            server.createContext("/xss-partial", ex -> {
                String q = query(ex, "q");
                String v = q == null ? "" : q;
                String escaped = v.replace("'", "&#39;").replace("\"", "&quot;").replace("`", "&#96;")
                        .replace("(", "&#40;").replace(")", "&#41;").replace(";", "&#59;");
                respond(ex, "<html><body>" + escaped + "</body></html>");
            });
            server.start();
            try {
                int port = server.getAddress().getPort();
                scenario.run(new HttpService("127.0.0.1", port, false), "http://127.0.0.1:" + port);
            } finally {
                server.stop(0);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static String query(com.sun.net.httpserver.HttpExchange ex, String key) {
        String raw = ex.getRequestURI().getRawQuery();
        if (raw == null) return null;
        for (String kv : raw.split("&")) {
            int eq = kv.indexOf('=');
            if (eq > 0 && kv.substring(0, eq).equals(key)) return URLDecoder.decode(kv.substring(eq + 1), StandardCharsets.UTF_8);
        }
        return null;
    }

    private static void respond(com.sun.net.httpserver.HttpExchange ex, String body) throws java.io.IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(200, b.length);
        try (var out = ex.getResponseBody()) { out.write(b); }
    }

    private static HttpMessage get(HttpService service, String target) {
        return new HttpMessage(Bytes.bytes("GET " + target + " HTTP/1.1\r\nHost: " + service.host() + ":" + service.port()
                + "\r\nConnection: close\r\n\r\n"));
    }

    private static HttpMessage getWithHeader(HttpService service, String target, String headerName, String headerValue) {
        return new HttpMessage(Bytes.bytes("GET " + target + " HTTP/1.1\r\nHost: " + service.host() + ":" + service.port()
                + "\r\n" + headerName + ": " + headerValue + "\r\nConnection: close\r\n\r\n"));
    }
}
