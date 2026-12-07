package opensuite.core;

import opensuite.spider.Cdp.JsonValue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

public final class TriageMcpTest {
    public void run() {
        Harness.suite("triage MCP");
        Harness.test("a snapshot counts findings without exporting any finding text", () -> {
            Issue sensitive = Issue.builder("private title").high().service(new HttpService("private.test", 443, true))
                    .path("/private?token=secret").evidence("private evidence").build();
            TriageSummary summary = TriageSummary.fromIssues(List.of(sensitive, Issue.builder("other high").high().build(),
                    Issue.builder("medium finding").medium().build(), Issue.builder("info finding").build()));
            Expect.isTrue(summary.json().equals("{\"high\":2,\"medium\":1,\"low\":0,\"information\":1}"), "counts only");
            Expect.isTrue(TriageSummary.parse(summary.json()).equals(summary), "the export is accepted by the reader");
            for (String bad : List.of(summary.json().replace("1}", "1,\"extra\":\"secret\"}"),
                    summary.json().replace("2,", "-2,"), summary.json().replace("2,", "2e1,"),
                    summary.json().replace("2,", "2147483648,"))) {
                boolean rejected = false;
                try { TriageSummary.parse(bad); } catch (RuntimeException e) { rejected = true; }
                Expect.isTrue(rejected, "invalid snapshot rejected");
            }
        });

        Harness.test("stdio negotiates a version and exposes only the read-only aggregate tool", () -> {
            String input = """
                    {"jsonrpc":"2.0","id":1,"method":"tools/list"}
                    {"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}
                    {"jsonrpc":"2.0","method":"notifications/initialized"}
                    {"jsonrpc":"2.0","id":2,"method":"tools/list"}
                    {"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_triage_summary","arguments":{}}}
                    {"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_triage_summary","arguments":{"url":"ignored"}}}
                    {"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"start_scan"}}
                    not json
                    {"jsonrpc":"2.0","id":6,"method":"ping"}
                    """;
            TriageSummary snapshot = new TriageSummary(2, 0, 1, 0);
            var replies = exchange(input, snapshot);
            Expect.isTrue(replies.size() == 8, "one framed response per request, none for initialized");
            Expect.isTrue(code(replies.get(0)) == -32002, "not initialized yet");
            var init = replies.get(1);
            Expect.isTrue("init".equals(init.get("id").asString()) && "2025-06-18".equals(init.get("result").get("protocolVersion").asString()), "ID and version");
            var tools = replies.get(2).get("result").get("tools").asArray();
            Expect.isTrue(tools.size() == 1 && tools.getFirst().get("annotations").get("readOnlyHint").asBoolean(), "only the read-only tool");
            String text = replies.get(3).get("result").get("content").at(0).get("text").asString();
            Expect.isTrue(TriageSummary.parse(text).equals(snapshot), "returns the snapshot");
            var badArguments = replies.get(4).get("result");
            Expect.isTrue(badArguments != null && badArguments.get("isError").asBoolean()
                    && badArguments.get("content").at(0).get("text").asString().contains("takes no arguments"),
                    "bad arguments come back as a tool error the client can read and correct");
            Expect.isTrue(code(replies.get(5)) == -32602, "an unknown tool is a protocol error");
            Expect.isTrue(code(replies.get(6)) == -32700 && replies.get(7).get("result").isObject(), "parse error doesn't end the session");
        });
        Harness.test("invalid initialization does not advance the MCP session", () -> {
            String input = """
                    {"jsonrpc":"2.0","method":"notifications/initialized"}
                    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}
                    {"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"unknown","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}
                    {"jsonrpc":"2.0","method":"notifications/initialized","params":[]}
                    {"jsonrpc":"2.0","id":3,"method":"tools/list"}
                    {"jsonrpc":"2.0","method":"notifications/initialized"}
                    {"jsonrpc":"2.0","id":4,"method":"tools/list"}
                    """;
            var replies = exchange(input, new TriageSummary(0, 0, 0, 0));
            Expect.isTrue(replies.size() == 4, "notifications have no responses");
            Expect.isTrue(code(replies.get(0)) == -32602, "client metadata is required");
            Expect.isTrue("2025-11-25".equals(replies.get(1).get("result").get("protocolVersion").asString()), "fallback version");
            Expect.isTrue(code(replies.get(2)) == -32002, "malformed notification did not initialize session");
            Expect.isTrue(replies.get(3).get("result").get("tools").isArray(), "valid notification initialized session");
        });
    }

    private static List<JsonValue> exchange(String input, TriageSummary snapshot) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            TriageMcp.serve(new ByteArrayInputStream(input.getBytes(StandardCharsets.UTF_8)), out, snapshot);
        } catch (IOException e) { throw new AssertionError(e); }
        return out.toString(StandardCharsets.UTF_8).lines().map(JsonValue::parseStrict).toList();
    }

    private static int code(JsonValue reply) { return reply.get("error").get("code").asInt(); }
}
