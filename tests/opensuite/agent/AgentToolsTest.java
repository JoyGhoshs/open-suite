package opensuite.agent;

import com.sun.net.httpserver.HttpServer;
import opensuite.agent.AgentProvider.Message;
import opensuite.agent.AgentProvider.ToolCall;
import opensuite.core.HttpService;
import opensuite.core.Issue;
import opensuite.core.SuiteContext;
import opensuite.spider.Cdp.JsonValue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;

public final class AgentToolsTest {

    public void run() {
        Harness.suite("agent tools");
        test("workspace files are contained, never overwritten, and comparable", () -> {
            Path workspace = Files.createTempDirectory("agent-workspace-");
            try {
                SuiteContext context = context(issue("Reflected input", Issue.Severity.HIGH, "/search"));
                ToolRegistry registry = ToolRegistry.localDefensive(context, workspace);
                Expect.isTrue(registry.tools().size() == 9, "nine local tools");
                for (String name : List.of("../escape", "a/b", "..", ".hidden")) {
                    expectMessage(() -> registry.call("write_findings_report", args("\"name\":" + AgentHttp.quote(name))),
                            "1-64 letters");
                }
                JsonValue saved = JsonValue.parseStrict(registry.call("write_findings_report", args("\"name\":\"first\"")));
                Expect.equal(saved.get("saved").asString(), "first.md", "report written under its own name");
                Path report = workspace.resolve("reports/first.md");
                Expect.isTrue(Files.isRegularFile(report) && Files.readString(report).contains("Reflected input"), "report content");
                expectMessage(() -> registry.call("write_findings_report", args("\"name\":\"first\"")), "already exists");

                JsonValue snapshot = JsonValue.parseStrict(registry.call("save_findings_snapshot", args("\"name\":\"before\"")));
                Expect.equal(snapshot.get("findings").raw(), "1", "snapshot holds every finding");
                context.restoreIssues(List.of(issue("Weak cookie", Issue.Severity.LOW, "/login")));
                JsonValue compared = JsonValue.parseStrict(registry.call("compare_findings_snapshot", args("\"name\":\"before\"")));
                Expect.equal(compared.get("added").at(0).asString(), "Weak cookie", "new finding reported as added");
                Expect.equal(compared.get("resolved").at(0).asString(), "Reflected input", "missing finding reported as resolved");
                Expect.equal(compared.get("delta").get("high").raw(), "-1", "severity delta follows the snapshot");
                expectMessage(() -> registry.call("compare_findings_snapshot", args("\"name\":\"missing\"")), "No such file");
            } finally {
                delete(workspace);
            }
        });
        test("an oversized result is a JSON error, not cut JSON text", () -> {
            Path workspace = Files.createTempDirectory("agent-workspace-");
            try {
                SuiteContext context = new SuiteContext();
                for (int i = 0; i < 200; i++) {
                    context.addIssue(issue("Finding " + i + " " + "x".repeat(150), Issue.Severity.LOW, "/path/" + i));
                }
                ToolRegistry registry = ToolRegistry.localDefensive(context, workspace);
                JsonValue result = JsonValue.parseStrict(registry.call("list_findings", args("\"limit\":200")));
                Expect.isTrue(result.isObject() && result.get("error") != null, "oversized result is a complete JSON object");
                JsonValue small = JsonValue.parseStrict(registry.call("list_findings", args("\"limit\":5")));
                Expect.equal(small.get("returned").raw(), "5", "a lower limit still answers");
            } finally {
                delete(workspace);
            }
        });
        test("the agent runs allowed tools, denies writes, and rejects tools outside its list", () -> {
            Path workspace = Files.createTempDirectory("agent-workspace-");
            try {
                SuiteContext context = context(issue("Reflected input", Issue.Severity.HIGH, "/search"));
                ToolRegistry registry = ToolRegistry.localDefensive(context, workspace);
                var asked = new ArrayList<String>();
                ApprovalBroker denyAll = request -> {
                    asked.add(request.tool());
                    return ApprovalBroker.Decision.DENY;
                };
                var scripted = new ScriptedProvider(List.of(
                        List.of(new ToolCall("call_1", "list_findings", "{}")),
                        List.of(new ToolCall("call_2", "write_findings_report", "{\"name\":\"denied\"}"))));
                ToolPermissions off = ToolPermissions.forAgent(AgentPolicy.HITL);
                off.set("list_findings", ToolPermissions.Mode.OFF);
                String answer = AgentRun.run(scripted, registry, () -> off, denyAll, "Review the findings", List.of(),
                        AgentRun.Options.standard(), null);
                Expect.equal(answer, "Done.", "the model's final text is returned");
                Expect.equal(asked, List.of("write_findings_report"), "only the enabled tool reached the operator");
                List<String> results = scripted.toolResults();
                Expect.equal(results.get(0), "Tool is turned off by the operator.", "a tool that is off is refused without asking");
                Expect.equal(results.get(1), "Tool call not approved.", "a denied call is reported, not run");
                Expect.isFalse(Files.exists(workspace.resolve("reports/denied.md")), "a denied write leaves no file");

                var allowed = new ArrayList<String>();
                ApprovalBroker allowOnce = request -> {
                    allowed.add(request.tool());
                    return ApprovalBroker.Decision.ALLOW_ONCE;
                };
                var writing = new ScriptedProvider(List.of(
                        List.of(new ToolCall("call_3", "get_triage_summary", "{}")),
                        List.of(new ToolCall("call_4", "save_findings_snapshot", "{}"))));
                AgentRun.run(writing, registry, AgentPolicy.AUTO, allowOnce, "Snapshot the findings", null);
                Expect.equal(allowed, List.of("save_findings_snapshot"), "Auto reads without asking and asks before the write");
                Expect.isTrue(writing.toolResults().get(0).contains("\"high\":1"), "counts were returned to the model");
                Expect.isTrue(writing.toolResults().get(1).contains("\"saved\""), "the approved write ran");
            } finally {
                delete(workspace);
            }
        });
        test("a follow-up keeps prior turns before the new prompt", () -> {
            var seen = new ArrayList<List<Message>>();
            AgentProvider provider = new AgentProvider() {
                @Override public String summarize(opensuite.core.TriageSummary counts) { throw new AssertionError("not used"); }
                @Override public Reply chat(List<Message> messages, List<AgentTool> tools) {
                    seen.add(messages);
                    return new Reply("Next step.", List.of());
                }
            };
            var history = List.of(Message.user("First"), Message.assistant("Earlier answer.", List.of()));
            AgentRun.run(provider, ToolRegistry.localDefensive(new SuiteContext(), Path.of("unused")), AgentPolicy.AUTO,
                    request -> ApprovalBroker.Decision.DENY, "Follow up", history, null);
            List<Message> sent = seen.get(0);
            Expect.equal(sent.size(), 3, "history and the new prompt are sent");
            Expect.equal(sent.get(1).text(), "Earlier answer.", "the earlier answer is kept");
            Expect.equal(sent.get(2).text(), "Follow up", "the new prompt is last");
        });
        test("MCP disclosure needs approval except for counts", () -> {
            Path workspace = Files.createTempDirectory("agent-workspace-");
            try {
                SuiteContext context = context(issue("private title", Issue.Severity.HIGH, "/secret"));
                ToolRegistry registry = ToolRegistry.localDefensive(context, workspace);
                var asked = new ArrayList<String>();
                ApprovalBroker deny = request -> {
                    asked.add(request.tool() + " from " + request.origin());
                    return ApprovalBroker.Decision.DENY;
                };
                PolicyToolSet live = new PolicyToolSet(registry, () -> ToolPermissions.forMcp(AgentPolicy.AUTO), deny, null);
                JsonValue counts = JsonValue.parseStrict(live.call("get_triage_summary", null));
                Expect.equal(counts.get("high").raw(), "1", "counts are served without a prompt in Auto");
                Expect.isTrue(asked.isEmpty(), "counts are not treated as a disclosure");
                expectMessage(() -> live.call("list_findings", args("\"limit\":5")), "denied");
                Expect.equal(asked, List.of("list_findings from MCP client"), "project detail needs approval even in Auto");
                PolicyToolSet strict = new PolicyToolSet(registry, () -> ToolPermissions.forMcp(AgentPolicy.HITL), request -> {
                    asked.add(request.tool());
                    return ApprovalBroker.Decision.ALLOW_ONCE;
                }, null);
                Expect.equal(JsonValue.parseStrict(strict.call("get_triage_summary", null)).get("high").raw(), "1",
                        "HITL still returns counts once allowed");
                Expect.equal(asked.get(asked.size() - 1), "get_triage_summary", "HITL asks even for counts");
                expectMessage(() -> live.call("make_coffee", args("")), "Unknown tool");
            } finally {
                delete(workspace);
            }
        });
        test("both schemas carry a tool conversation across turns", () -> {
            for (String schema : new String[]{"openai", "anthropic"}) {
                boolean openai = schema.equals("openai");
                String path = openai ? "/v1/chat/completions" : "/v1/messages";
                AtomicReference<String> reply = new AtomicReference<>(openai
                        ? "{\"choices\":[{\"message\":{\"content\":\"Checking.\",\"tool_calls\":[{\"id\":\"call_1\","
                          + "\"type\":\"function\",\"function\":{\"name\":\"get_triage_summary\",\"arguments\":\"{}\"}}]}}]}"
                        : "{\"content\":[{\"type\":\"text\",\"text\":\"Checking.\"},{\"type\":\"tool_use\",\"id\":\"toolu_1\","
                          + "\"name\":\"get_triage_summary\",\"input\":{}}]}");
                var received = new CopyOnWriteArrayList<JsonValue>();
                HttpServer server = server();
                server.createContext(path, exchange -> {
                    try (exchange) {
                        received.add(JsonValue.parseStrict(
                                new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                        byte[] body = reply.get().getBytes(StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(200, 0);
                        exchange.getResponseBody().write(body);
                    }
                });
                server.start();
                try {
                    AgentProvider provider = AgentProvider.create(config(server, schema));
                    AgentTool summary = ToolRegistry.localDefensive(new SuiteContext(),
                            Path.of(System.getProperty("java.io.tmpdir"), "agent-fixture")).find("get_triage_summary");
                    AgentProvider.Reply first = provider.chat(List.of(Message.user("Review")), List.of(summary));
                    Expect.equal(first.calls().size(), 1, schema + " reply carries one tool call");
                    ToolCall call = first.calls().get(0);
                    Expect.isTrue(call.name().equals("get_triage_summary") && !call.id().isBlank(), schema + " call keeps its id and name");
                    JsonValue firstBody = received.get(0);
                    Expect.isTrue(firstBody.get("tools").asArray().size() == 1, schema + " advertises the tool");
                    String callId = call.id();
                    if (openai) Expect.equal(call.argumentsJson(), "{}", "OpenAI arguments stay JSON text");
                    else Expect.equal(call.argumentsJson(), "{}", "Anthropic input is sent back as JSON");

                    provider.chat(List.of(Message.user("Review"), Message.assistant(first.text(), first.calls()),
                            Message.tool(callId, call.name(), "{\"high\":1}")), List.of(summary));
                    JsonValue second = received.get(1);
                    var messages = second.get("messages").asArray();
                    if (openai) {
                        Expect.equal(messages.size(), 4, "OpenAI keeps one message per turn");
                        JsonValue assistant = messages.get(2);
                        Expect.equal(assistant.get("tool_calls").at(0).get("id").asString(), callId, "assistant call id echoed");
                        Expect.equal(messages.get(3).get("role").asString(), "tool", "tool result has the tool role");
                        Expect.equal(messages.get(3).get("tool_call_id").asString(), callId, "tool result names its call");
                    } else {
                        Expect.equal(messages.size(), 3, "Anthropic groups tool results into one user message");
                        List<JsonValue> assistant = messages.get(1).get("content").asArray();
                        Expect.equal(assistant.get(assistant.size() - 1).get("type").asString(), "tool_use", "tool_use block echoed");
                        List<JsonValue> results = messages.get(2).get("content").asArray();
                        Expect.equal(results.get(0).get("type").asString(), "tool_result", "tool_result block returned");
                        Expect.equal(results.get(0).get("tool_use_id").asString(), callId, "tool_result names its call");
                    }

                    String twoResults = openai
                            ? "{\"choices\":[{\"message\":{\"content\":\"\",\"tool_calls\":[{\"id\":\"a\",\"type\":\"function\","
                              + "\"function\":{\"name\":\"get_triage_summary\",\"arguments\":\"{}\"}},{\"id\":\"b\",\"type\":\"function\","
                              + "\"function\":{\"name\":\"get_triage_summary\",\"arguments\":\"{}\"}}]}}]}"
                            : "{\"content\":[{\"type\":\"tool_use\",\"id\":\"a\",\"name\":\"get_triage_summary\",\"input\":{}},"
                              + "{\"type\":\"tool_use\",\"id\":\"b\",\"name\":\"get_triage_summary\",\"input\":{}}]}";
                    reply.set(twoResults);
                    AgentProvider.Reply pair = provider.chat(List.of(Message.user("Review")), List.of(summary));
                    Expect.equal(pair.calls().size(), 2, schema + " two calls in one reply are kept");
                    if (!openai) {
                        provider.chat(List.of(Message.user("Review"), Message.assistant(pair.text(), pair.calls()),
                                Message.tool("a", "get_triage_summary", "{}"), Message.tool("b", "get_triage_summary", "{}")),
                                List.of(summary));
                        var grouped = received.get(received.size() - 1).get("messages").asArray();
                        Expect.equal(grouped.size(), 3, "two results become one user message");
                        Expect.equal(grouped.get(2).get("content").asArray().size(), 2, "both results are in that message");
                    }
                } finally {
                    server.stop(0);
                }
            }
        });
        test("an HTTP 400 shows the endpoint's reason", () -> {
            HttpServer server = server();
            server.createContext("/v1/chat/completions", exchange -> {
                try (exchange) {
                    exchange.getRequestBody().readAllBytes();
                    byte[] body = "{\"error\":{\"message\":\"registry.ollama.ai/library/gemma does not support tools\"}}"
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(400, body.length);
                    exchange.getResponseBody().write(body);
                }
            });
            server.start();
            try {
                AgentTool summary = ToolRegistry.localDefensive(new SuiteContext(), Path.of("unused")).find("get_triage_summary");
                AgentProvider provider = AgentProvider.create(config(server, "openai"));
                expectMessage(() -> provider.chat(List.of(Message.user("hi")), List.of(summary)), "does not support tools");
            } finally {
                server.stop(0);
            }
        });
    }

    private static SuiteContext context(Issue issue) {
        SuiteContext context = new SuiteContext();
        context.addIssue(issue);
        return context;
    }

    private static Issue issue(String title, Issue.Severity severity, String path) {
        return Issue.builder(title).severity(severity).certain()
                .service(new HttpService("app.test", 443, true)).path(path).build();
    }

    private static JsonValue args(String body) throws IOException {
        return JsonValue.parseStrict("{" + body + "}");
    }

    private static HttpServer server() throws IOException {
        return HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    }

    private static AgentConfig config(HttpServer server, String schema) {
        AgentConfig config = new AgentConfig();
        config.baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/v1/";
        config.schema = schema;
        config.model = "fixture";
        return config;
    }

    private static void test(String name, CheckedAction action) {
        Harness.test(name, () -> {
            try {
                action.run();
            } catch (Exception e) {
                throw new AssertionError(e);
            }
        });
    }

    @FunctionalInterface
    private interface CheckedAction { void run() throws Exception; }

    /** A provider that replays prepared tool calls, then answers with text. */
    private static final class ScriptedProvider implements AgentProvider {
        private final List<List<ToolCall>> rounds;
        private final List<String> results = new ArrayList<>();
        private int round;
        private int seen;

        ScriptedProvider(List<List<ToolCall>> rounds) { this.rounds = rounds; }

        List<String> toolResults() { return results; }

        @Override public String summarize(opensuite.core.TriageSummary counts) { throw new AssertionError("not used"); }

        @Override public Reply chat(List<Message> messages, List<AgentTool> tools) {
            for (Message message : messages.subList(seen, messages.size())) {
                if (message.role() == Role.TOOL) results.add(message.text());
            }
            seen = messages.size();
            if (round < rounds.size()) return new Reply("", rounds.get(round++));
            return new Reply("Done.", List.of());
        }
    }

    private static void expectMessage(ThrowingAction action, String expected) throws Exception {
        try {
            action.run();
            throw new AssertionError("expected a failure mentioning: " + expected);
        } catch (Exception e) {
            String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            Expect.isTrue(message.contains(expected), "failure message was: " + message);
        }
    }

    @FunctionalInterface
    private interface ThrowingAction { void run() throws Exception; }

    private static void delete(Path root) throws IOException {
        if (!Files.exists(root)) return;
        try (var walk = Files.walk(root)) {
            for (Path path : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
        }
    }
}
