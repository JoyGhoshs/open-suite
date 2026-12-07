package opensuite.core;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** The REST API: who is let in, and what each endpoint answers. */
public final class RestApiTest {

    public void run() {
        Harness.suite("rest api");

        Harness.test("a request needs an enabled key unless keys are switched off", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            String good = RestApi.newKey(), disabled = RestApi.newKey();
            try {
                s.set(RestApi.KEYS, "true\tci\t2026-01-01\t" + RestApi.hash(good) + "\nfalse\told\t2025-01-01\t" + RestApi.hash(disabled) + "\n");
                RestApi api = ctx.restApi();
                Expect.isTrue(api.handle("GET", "/v0.1/", "").status().startsWith("401"), "no key");
                Expect.isTrue(api.handle("GET", "/not-the-key/v0.1/", "").status().startsWith("401"), "a wrong key");
                Expect.isTrue(api.handle("GET", "/" + disabled + "/v0.1/", "").status().startsWith("401"), "a disabled key");
                Expect.isTrue(api.handle("GET", "/" + good + "/v0.1/", "").status().startsWith("200"), "the key");
                Expect.isTrue(!s.get(RestApi.KEYS, "").contains(good), "the key itself is not what is stored");
                s.set(RestApi.NO_KEY, "true");
                Expect.isTrue(api.handle("GET", "/v0.1/", "").status().startsWith("200"), "keys switched off");
            } finally { s.remove(RestApi.KEYS); s.remove(RestApi.NO_KEY); }
        });

        Harness.test("HTTP framing is validated before dispatch", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                String line = "GET /v0.1/ HTTP/1.1\r\n";
                String[][] cases = {
                        {"200", "Host: localhost\r\n\r\n"},
                        {"200", "Content-Length: 2\r\n\r\n{}"},
                        {"400", "Host: localhost\r\n"},
                        {"400", "Content-Length: 3\r\n\r\n{}"},
                        {"400", "Content-Length: 0\r\ncontent-length: 1\r\n\r\nx"},
                        {"400", "Content-Length : 0\r\n\r\n"},
                        {"400", "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"},
                        {"400", "Content-Length: 1\r\n\r\n\u00ff"},
                        {"413", "Content-Length: 1048577\r\n\r\n"},
                        {"431", "X-Large: " + "a".repeat(65536) + "\r\n\r\n"}
                };
                for (String[] test : cases) {
                    byte[] request = (line + test[1]).getBytes(StandardCharsets.ISO_8859_1);
                    RestApi.Response response = api.readRequest(new ByteArrayInputStream(request));
                    Expect.isTrue(response.status().startsWith(test[0]), test[0] + ": " + response);
                }
            } catch (java.io.IOException e) {
                throw new AssertionError(e);
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("a scan is started for each URL and can be followed by its task id", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\":[\"http://a.test/\"]}").status().startsWith("503"), "no scanner yet");
                List<String> launched = new ArrayList<>();
                ctx.setScanLauncher((url, audit) -> { launched.add(url + " " + audit); return null; });
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{}").status().startsWith("400"), "no URLs");
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\":[\"file:///etc/passwd\"]}").status().startsWith("400"), "only http and https are scanned");
                Expect.isTrue(launched.isEmpty(), "and nothing was launched for the refused requests");
                RestApi.Response made = api.handle("POST", "/v0.1/scan", "{\"urls\": [\"http://a.test/\", \"https://b.test/x\"], \"audit\": false}");
                Expect.isTrue(made.status().startsWith("201") && made.headers().containsKey("Location"), "created, with a Location");
                Expect.isTrue(launched.equals(List.of("http://a.test/ false", "https://b.test/x false")), "launched " + launched);
                RestApi.Response status = api.handle("GET", "/v0.1/scan/" + made.headers().get("Location"), "");
                Expect.isTrue(status.status().startsWith("200") && status.body().contains("\"scan_status\":\"initializing\""), status.body());
                Expect.isTrue(api.handle("GET", "/v0.1/scan/999", "").status().startsWith("404"), "an unknown task id");
                Expect.isTrue(api.handle("GET", "/v0.1/scan", "").status().startsWith("405"), "the wrong method");
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("a scan body is read as JSON, not as a pattern", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                List<String> launched = new ArrayList<>();
                ctx.setScanLauncher((url, audit) -> { launched.add(url + " " + audit); return null; });
                // The old pattern reader took the URL out of this one and ignored the odd audit value.
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\": [\"http://a.test/\"]").status().startsWith("400"), "unterminated");
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "[\"http://a.test/\"]").status().startsWith("400"), "not an object");
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\": \"http://a.test/\"}").status().startsWith("400"), "urls is not an array");
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\": [7]}").status().startsWith("400"), "a URL is not a string");
                Expect.isTrue(api.handle("POST", "/v0.1/scan", "{\"urls\": [\"http://a.test/\"], \"audit\": \"yes\"}").status().startsWith("400"), "audit is not a boolean");
                String prefix = "{\"urls\":[\"http://a.test/\"]";
                for (String malformed : List.of(prefix + "} null", prefix + ",\"urls\":[]}",
                        prefix + ",\"unknown\":01}", prefix + ",\"unknown\":\"a\nb\"}",
                        prefix + ",\"unknown\":" + "[".repeat(40) + "0" + "]".repeat(40) + "}")) {
                    Expect.isTrue(api.handle("POST", "/v0.1/scan", malformed).status().startsWith("400"), "invalid JSON accepted");
                }
                Expect.isTrue(launched.isEmpty(), "nothing was launched: " + launched);
                RestApi.Response made = api.handle("POST", "/v0.1/scan", "{\"urls\": [\"http://a.test/\\u003fx\\u003dy\"]}");
                Expect.isTrue(made.status().startsWith("201"), made.body());
                Expect.isTrue(launched.equals(List.of("http://a.test/?x=y true")), "escapes are decoded: " + launched);
                StringBuilder many = new StringBuilder("{\"urls\":[");
                for (int i = 0; i <= RestApi.MAX_URLS; i++) many.append(i == 0 ? "" : ",").append("\"http://a.test/").append(i).append('"');
                Expect.isTrue(api.handle("POST", "/v0.1/scan", many.append("]}").toString()).status().startsWith("400"), "too many URLs");
                Expect.isTrue(launched.size() == 1, "and only the one scan ran: " + launched);
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("a scan follows the tasks it created and says when one failed", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                // A scan somebody else started must not be read as part of this one.
                ScanTask other = new ScanTask(ScanTask.Type.LIVE_ACTIVE, "other", "started elsewhere");
                ctx.addTask(other);
                ScanTask[] mine = new ScanTask[1];
                ctx.setScanLauncher((url, audit) -> {
                    ScanTask t = new ScanTask(ScanTask.Type.LIVE_ACTIVE, "mine", "rest");
                    ctx.addTask(t);
                    mine[0] = t;
                    return t;
                });
                RestApi.Response made = api.handle("POST", "/v0.1/scan", "{\"urls\": [\"http://a.test/\"]}");
                RestApi.Response status = api.handle("GET", "/v0.1/scan/" + made.headers().get("Location"), "");
                Expect.isTrue(status.body().contains("\"scan_tasks\":[" + mine[0].number + "]"), status.body());
                Expect.isTrue(status.body().contains("\"scan_status\":\"running\""), status.body());

                mine[0].setFailure("The scan engine went away");
                RestApi.Response failed = api.handle("GET", "/v0.1/scan/" + made.headers().get("Location"), "");
                Expect.isTrue(failed.body().contains("\"scan_status\":\"failed\""), failed.body());
                Expect.isTrue(failed.body().contains("\"scan_error\":\"The scan engine went away\""), failed.body());

                mine[0].setNote("");
                ScanTask done = new ScanTask(ScanTask.Type.LIVE_ACTIVE, "done", "rest");
                done.setState(ScanTask.State.FINISHED);
                ctx.removeTask(mine[0]);
                ctx.addTask(done);
                ctx.setScanLauncher((url, audit) -> done);
                RestApi.Response again = api.handle("POST", "/v0.1/scan", "{\"urls\": [\"http://b.test/\"]}");
                RestApi.Response finished = api.handle("GET", "/v0.1/scan/" + again.headers().get("Location"), "");
                Expect.isTrue(finished.body().contains("\"scan_status\":\"succeeded\""), finished.body());
                Expect.isTrue(!finished.body().contains("\"scan_error\""), finished.body());
            } finally { s.remove(RestApi.NO_KEY); }
        });

        Harness.test("history is paged by the id of the last entry seen", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                List<Integer> ids = new ArrayList<>();
                for (int i = 1; i <= 5; i++) {
                    LogEntry e = new LogEntry("proxy", new HttpService("h.test", 80, false),
                            new HttpMessage(("GET /p" + i + " HTTP/1.1\r\nHost: h.test\r\n\r\n").getBytes()));
                    ctx.store().add(e);
                    ids.add(e.number());
                }
                RestApi.Response page = api.handle("GET", "/v0.1/history?limit=2", "");
                Expect.isTrue(page.status().startsWith("200"), page.body());
                Expect.isTrue(page.body().contains("\"id\":" + ids.get(3)) && page.body().contains("\"id\":" + ids.get(4))
                        && !page.body().contains("\"id\":" + ids.get(2)), page.body());
                Expect.isTrue(String.valueOf(ids.get(3)).equals(page.headers().get("X-Next-Before")), "the next page ends before the third-from-last");
                RestApi.Response older = api.handle("GET", "/v0.1/history?limit=2&before=" + page.headers().get("X-Next-Before"), "");
                Expect.isTrue(older.body().contains("\"id\":" + ids.get(1)) && older.body().contains("\"id\":" + ids.get(2)), older.body());
                RestApi.Response oldest = api.handle("GET", "/v0.1/history?limit=2&before=" + older.headers().get("X-Next-Before"), "");
                Expect.isTrue(oldest.body().contains("\"id\":" + ids.get(0)) && !oldest.headers().containsKey("X-Next-Before"), oldest.body());
            } finally { s.remove(RestApi.NO_KEY); ctx.store().clear(); }
        });

        Harness.test("history refuses a paging that cannot be answered", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                RestApi api = ctx.restApi();
                LogEntry only = new LogEntry("proxy", new HttpService("h.test", 80, false),
                        new HttpMessage("GET / HTTP/1.1\r\nHost: h.test\r\n\r\n".getBytes()));
                ctx.store().add(only);
                for (String query : List.of("limit=0", "limit=00", "limit=-1", "limit=abc", "limit=1&limit=2",
                        "before=0", "before=x", "before=1&before=1", "before=2147483648")) {
                    Expect.isTrue(api.handle("GET", "/v0.1/history?" + query, "").status().startsWith("400"), query);
                }
                Expect.isTrue(api.handle("GET", "/v0.1/history?before=" + (only.number() + 1), "").status().startsWith("410"), "an id no longer held");
                Expect.isTrue(api.handle("GET", "/v0.1/history?before=2147483647", "").status().startsWith("410"), "a valid ten-digit cursor can be parsed");
                Expect.isTrue(api.handle("GET", "/v0.1/history?unknown=1", "").status().startsWith("200"), "other parameters are ignored");
            } finally { s.remove(RestApi.NO_KEY); ctx.store().clear(); }
        });

        Harness.test("a large history limit returns at most 500 rows", () -> {
            SuiteContext ctx = new SuiteContext();
            Settings s = ctx.settings();
            try {
                s.set(RestApi.NO_KEY, "true");
                HttpService service = new HttpService("h.test", 80, false);
                for (int i = 0; i < 501; i++) {
                    ctx.store().add(new LogEntry("proxy", service,
                            new HttpMessage("GET / HTTP/1.1\r\nHost: h.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII))));
                }
                RestApi api = ctx.restApi();
                RestApi.Response page = api.handle("GET", "/v0.1/history?limit=2147483647", "");
                Expect.isTrue(opensuite.spider.Cdp.JsonValue.parse(page.body()).asArray().size() == 500, "capped page");
                RestApi.Response older = api.handle("GET", "/v0.1/history?before=" + page.headers().get("X-Next-Before"), "");
                Expect.isTrue(opensuite.spider.Cdp.JsonValue.parse(older.body()).asArray().size() == 1, "remaining entry");
            } finally { s.remove(RestApi.NO_KEY); ctx.store().clear(); }
        });

        Harness.test("text is escaped in the JSON it answers with", () -> {
            Expect.isTrue("\"a\\\"b\\\\c\\nd\\u0001\"".equals(RestApi.str("a\"b\\c\nd\u0001")), RestApi.str("a\"b\\c\nd\u0001"));
        });
    }
}
