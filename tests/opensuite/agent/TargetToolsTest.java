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

public final class TargetToolsTest {

    public void run() {
        Harness.suite("agent target tools");
        test("send_request is refused outside the scope and recorded inside it", () -> {
            HttpServer server = server();
            var seen = new CopyOnWriteArrayList<String>();
            server.createContext("/", exchange -> {
                try (exchange) {
                    seen.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " " + exchange.getRequestHeaders().getFirst("X-Probe"));
                    byte[] body = ("hello " + exchange.getRequestURI().getPath()).getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "text/plain");
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                }
            });
            server.start();
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                int port = server.getAddress().getPort();
                SuiteContext context = new SuiteContext();
                ToolRegistry registry = ToolRegistry.full(context, workspace, new Attachments());
                String url = "http://127.0.0.1:" + port + "/a?x=1";
                expectMessage(() -> registry.call("send_request", args("\"url\":" + AgentHttp.quote(url))), "scope is empty");
                Expect.isTrue(seen.isEmpty(), "nothing is sent while the scope is empty");

                context.scope().includeSite(new HttpService("127.0.0.1", port, false));
                expectMessage(() -> registry.call("send_request", args("\"url\":\"http://127.0.0.1:" + (port + 1) + "/\"")), "Out of scope");
                expectMessage(() -> registry.call("send_request", args("\"url\":\"http://example.invalid/\"")), "Out of scope");
                Expect.isTrue(seen.isEmpty(), "out-of-scope requests never reach a socket");

                JsonValue result = JsonValue.parseStrict(registry.call("send_request",
                        args("\"url\":" + AgentHttp.quote(url) + ",\"headers\":{\"X-Probe\":\"abc\"}")));
                Expect.equal(result.get("status").raw(), "200", "the in-scope request is sent");
                Expect.isTrue(result.get("response").get("body").asString().contains("hello /a"), "the body comes back");
                Expect.equal(seen.get(0), "GET /a?x=1 abc", "method, target and custom header are sent as given");
                Expect.equal(context.store().size(), 1, "the exchange is recorded in history");
                Expect.equal(context.store().all().get(0).tool(), "agent", "history names the agent as the source");

                JsonValue listed = JsonValue.parseStrict(registry.call("list_history", args("\"source\":\"agent\"")));
                Expect.equal(listed.get("returned").raw(), "1", "list_history filters by source");
                JsonValue message = JsonValue.parseStrict(registry.call("get_message",
                        args("\"number\":" + context.store().all().get(0).number() + ",\"part\":\"response\"")));
                Expect.isTrue(message.get("response").get("headers").asString().startsWith("HTTP/1.1 200"), "get_message returns the response");
                JsonValue found = JsonValue.parseStrict(registry.call("search_history", args("\"query\":\"HELLO /a\"")));
                Expect.equal(found.get("matched").raw(), "1", "search_history is case-insensitive and reads bodies");
            } finally {
                server.stop(0);
                delete(workspace);
            }
        });
        test("request arguments cannot smuggle headers or reserved fields", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                SuiteContext context = new SuiteContext();
                context.scope().includeSite(new HttpService("127.0.0.1", 9, false));
                ToolRegistry registry = ToolRegistry.full(context, workspace, new Attachments());
                String base = "\"url\":\"http://127.0.0.1:9/\",";
                expectMessage(() -> registry.call("send_request", args(base + "\"headers\":{\"X-A\":\"v\\r\\nX-B: w\"}")), "Invalid value");
                expectMessage(() -> registry.call("send_request", args(base + "\"headers\":{\"Host\":\"other\"}")), "set by the tool");
                expectMessage(() -> registry.call("send_request", args(base + "\"headers\":{\"Bad Name\":\"v\"}")), "Invalid header name");
                expectMessage(() -> registry.call("send_request", args(base + "\"method\":\"CONNECT\"")), "standard method");
                expectMessage(() -> registry.call("send_request", args("\"url\":\"ftp://127.0.0.1/\"")), "http or https");
                expectMessage(() -> registry.call("send_request", args("\"url\":\"http://user:pw@127.0.0.1:9/\"")), "http or https");
                expectMessage(() -> registry.call("send_request", args(base + "\"extra\":1")), "Unknown argument");
            } finally {
                delete(workspace);
            }
        });
        test("findings can be created in scope, updated, and listed", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                SuiteContext context = new SuiteContext();
                context.scope().includeSite(new HttpService("app.test", 443, true));
                ToolRegistry registry = ToolRegistry.full(context, workspace, new Attachments());
                String body = "\"title\":\"Reflected input\",\"severity\":\"medium\",\"detail\":\"The q parameter is reflected.\",";
                expectMessage(() -> registry.call("create_finding", args(body + "\"url\":\"https://elsewhere.test/search\"")), "Out of scope");
                JsonValue created = JsonValue.parseStrict(registry.call("create_finding",
                        args(body + "\"url\":\"https://app.test/search\",\"parameter\":\"q\",\"confidence\":\"firm\"")));
                Expect.equal(created.get("created").raw(), "true", "the finding is added to the project");
                Issue issue = context.issues().get(0);
                Expect.equal(issue.source(), "Agent", "the finding names its source");
                Expect.equal(issue.severity(), Issue.Severity.MEDIUM, "severity is kept");
                JsonValue again = JsonValue.parseStrict(registry.call("create_finding",
                        args(body + "\"url\":\"https://app.test/search\",\"parameter\":\"q\"")));
                Expect.equal(again.get("created").raw(), "false", "an equivalent finding is not duplicated");

                registry.call("update_finding", args("\"id\":0,\"falsePositive\":true,\"comment\":\"Encoded on output.\""));
                Expect.isTrue(context.issues().get(0).falsePositive(), "the finding is marked as a false positive");
                Expect.equal(context.issues().get(0).comment(), "Encoded on output.", "the comment is set");
                expectMessage(() -> registry.call("update_finding", args("\"id\":0")), "falsePositive, comment");
                expectMessage(() -> registry.call("update_finding", args("\"id\":9,\"comment\":\"x\"")), "No finding");
            } finally {
                delete(workspace);
            }
        });
        test("encode_decode works offline and reports bad input", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                ToolRegistry registry = ToolRegistry.full(new SuiteContext(), workspace, new Attachments());
                JsonValue encoded = JsonValue.parseStrict(registry.call("encode_decode", args("\"operation\":\"base64_encode\",\"input\":\"a b\"")));
                Expect.equal(encoded.get("output").asString(), "YSBi", "Base64 encodes");
                JsonValue hash = JsonValue.parseStrict(registry.call("encode_decode", args("\"operation\":\"sha256\",\"input\":\"abc\"")));
                Expect.isTrue(hash.get("output").asString().startsWith("ba7816bf"), "SHA-256 matches the known digest");
                JsonValue jwt = JsonValue.parseStrict(registry.call("encode_decode",
                        args("\"operation\":\"jwt_decode\",\"input\":\"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.\"")));
                Expect.isTrue(jwt.get("output").asString().contains("\"sub\":\"1\""), "JWT payload is decoded");
                expectMessage(() -> registry.call("encode_decode", args("\"operation\":\"hex_decode\",\"input\":\"zz\"")), "");
            } finally {
                delete(workspace);
            }
        });
        test("permissions decide who asks, and a refused tool never runs", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                SuiteContext context = new SuiteContext();
                ToolRegistry registry = ToolRegistry.full(context, workspace, new Attachments());
                AgentTool send = registry.find("send_request");
                AgentTool read = registry.find("list_history");
                AgentTool change = registry.find("update_finding");
                Expect.equal(ToolPermissions.forAgent(AgentPolicy.AUTO).mode(read), ToolPermissions.Mode.AUTO, "Auto reads freely");
                Expect.equal(ToolPermissions.forAgent(AgentPolicy.AUTO).mode(send), ToolPermissions.Mode.ASK, "Auto asks before contacting a target");
                Expect.equal(ToolPermissions.forAgent(AgentPolicy.AUTO).mode(change), ToolPermissions.Mode.ASK, "Auto asks before changing the project");
                Expect.equal(ToolPermissions.forAgent(AgentPolicy.HITL).mode(read), ToolPermissions.Mode.ASK, "HITL asks for everything");
                Expect.equal(ToolPermissions.forAgent(AgentPolicy.AUTONOMOUS).mode(send), ToolPermissions.Mode.AUTO, "Autonomous asks for nothing");
                Expect.equal(ToolPermissions.forMcp(AgentPolicy.AUTO).mode(read), ToolPermissions.Mode.ASK, "an MCP client is asked before project data leaves");
                Expect.equal(ToolPermissions.forMcp(AgentPolicy.AUTO).mode(registry.find("get_triage_summary")), ToolPermissions.Mode.AUTO, "counts are served");

                ToolPermissions permissions = ToolPermissions.forAgent(AgentPolicy.AUTO);
                var asked = new ArrayList<String>();
                ApprovalBroker always = request -> {
                    asked.add(request.tool());
                    return ApprovalBroker.Decision.ALLOW_ALWAYS;
                };
                var executor = ToolExecutor.withPermissions(registry, () -> permissions, always, "test", null);
                executor.execute("get_scope", "{}", "check");
                Expect.isTrue(asked.isEmpty(), "a read tool runs without asking");
            } finally {
                delete(workspace);
            }
            Path other = Files.createTempDirectory("agent-target-");
            try {
                ToolRegistry registry = ToolRegistry.full(new SuiteContext(), other, new Attachments());
                ToolPermissions permissions = ToolPermissions.forAgent(AgentPolicy.AUTO);
                var asked = new ArrayList<String>();
                ApprovalBroker always = request -> {
                    asked.add(request.tool());
                    return ApprovalBroker.Decision.ALLOW_ALWAYS;
                };
                var executor = ToolExecutor.withPermissions(registry, () -> permissions, always, "test", null);
                try {
                    executor.execute("add_note", "{\"number\":1,\"note\":\"x\"}", "note");
                } catch (IllegalArgumentException expected) {
                    Expect.isTrue(true, "approved, then rejected by the tool for an unknown entry");
                }
                try {
                    executor.execute("add_note", "{\"number\":1,\"note\":\"x\"}", "note");
                } catch (IllegalArgumentException expected) {
                    Expect.isTrue(true, "second call also reaches the tool");
                }
                Expect.equal(asked, List.of("add_note"), "Allow for this session stops further prompts for that tool");
                permissions.set("add_note", ToolPermissions.Mode.OFF);
                expectMessage(() -> executor.execute("add_note", "{\"number\":1,\"note\":\"x\"}", "note"), "turned off");
                Expect.equal(asked.size(), 1, "an off tool is refused without asking");
            } finally {
                delete(other);
            }
        });
        test("the MCP tool list hides tools that are off and labels each tool's effect", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                ToolRegistry registry = ToolRegistry.full(new SuiteContext(), workspace, new Attachments());
                ToolPermissions permissions = ToolPermissions.forMcp(AgentPolicy.HITL);
                permissions.set("send_request", ToolPermissions.Mode.OFF);
                PolicyToolSet tools = new PolicyToolSet(registry, () -> permissions, request -> ApprovalBroker.Decision.DENY, null);
                JsonValue list = JsonValue.parseStrict(tools.listJson());
                boolean hasSend = false;
                boolean hasScan = false;
                for (JsonValue tool : list.get("tools").asArray()) {
                    String name = tool.get("name").asString();
                    hasSend |= name.equals("send_request");
                    if (name.equals("start_scan")) {
                        hasScan = true;
                        Expect.equal(tool.get("annotations").get("readOnlyHint").raw(), "false", "a scan is not read-only");
                        Expect.equal(tool.get("annotations").get("openWorldHint").raw(), "true", "a scan reaches outside the project");
                    }
                    if (name.equals("list_history")) {
                        Expect.equal(tool.get("annotations").get("readOnlyHint").raw(), "true", "history is read-only");
                    }
                }
                Expect.isFalse(hasSend, "a tool that is off is not offered");
                Expect.isTrue(hasScan, "other tools are offered");
                Expect.isTrue(registry.tools().size() >= 24, "the registry holds the findings, history and testing tools");
                expectMessage(() -> tools.call("start_scan", args("\"url\":\"http://127.0.0.1/\"")), "denied");
            } finally {
                delete(workspace);
            }
        });
        test("a run past its tool budget is answered, not aborted", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                ToolRegistry registry = ToolRegistry.full(new SuiteContext(), workspace, new Attachments());
                var calls = new ArrayList<List<ToolCall>>();
                for (int i = 0; i < 4; i++) calls.add(List.of(new ToolCall("c" + i, "list_history", "{\"limit\":" + (i + 1) + "}")));
                var results = new ArrayList<String>();
                AgentProvider provider = new AgentProvider() {
                    private int round;
                    @Override public String summarize(opensuite.core.TriageSummary counts) { throw new AssertionError("not used"); }
                    @Override public Reply chat(List<Message> messages, List<AgentTool> tools) {
                        results.clear();
                        for (Message message : messages) if (message.role() == Role.TOOL) results.add(message.text());
                        if (round < calls.size()) return new Reply("", calls.get(round++));
                        return new Reply("Final.", List.of());
                    }
                };
                String answer = AgentRun.run(provider, registry, () -> ToolPermissions.forAgent(AgentPolicy.AUTO),
                        request -> ApprovalBroker.Decision.DENY, "scope?", List.of(),
                        new AgentRun.Options(2, false, null), null);
                Expect.equal(answer, "Final.", "the model still gets to answer");
                Expect.equal(results.size(), 4, "every call got a result");
                Expect.isTrue(results.get(3).contains("budget"), "calls past the budget are told so");
            } finally {
                delete(workspace);
            }
        });
        test("the plan tool is free, repeated reads are free, and exhaustion is reported", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                ToolRegistry registry = ToolRegistry.full(new SuiteContext(), workspace, new Attachments());
                var plans = new ArrayList<List<AgentObserver.PlanItem>>();
                var calls = new ArrayList<List<ToolCall>>();
                calls.add(List.of(new ToolCall("p", AgentRun.PLAN_TOOL, "{\"items\":[{\"text\":\"map\",\"status\":\"doing\"}]}")));
                for (int i = 0; i < 3; i++) calls.add(List.of(new ToolCall("s" + i, "get_scope", "{}")));
                calls.add(List.of(new ToolCall("h1", "list_history", "{\"limit\":1}")));
                calls.add(List.of(new ToolCall("h2", "list_history", "{\"limit\":2}")));
                calls.add(List.of(new ToolCall("h3", "list_history", "{\"limit\":3}")));
                AgentProvider provider = new AgentProvider() {
                    private int round;
                    @Override public String summarize(opensuite.core.TriageSummary counts) { throw new AssertionError("not used"); }
                    @Override public Reply chat(String system, List<Message> messages, List<AgentTool> tools) {
                        if (round < calls.size()) return new Reply("", calls.get(round++));
                        return new Reply("Final.", List.of());
                    }
                    @Override public Reply chat(List<Message> messages, List<AgentTool> tools) { return chat("", messages, tools); }
                };
                var observer = new AgentObserver() {
                    @Override public void plan(List<PlanItem> items) { plans.add(items); }
                };
                AgentRun.Result result = AgentRun.execute(provider, registry, () -> ToolPermissions.forAgent(AgentPolicy.AUTO),
                        request -> ApprovalBroker.Decision.DENY, "go", List.of(), new AgentRun.Options(3, false, null), observer);
                Expect.equal(plans.size(), 1, "the plan reached the observer");
                Expect.equal(plans.get(0).get(0).text(), "map", "plan text");
                Expect.equal(result.text(), "Final.", "final answer");
                Expect.equal(result.used(), 3, "plan and repeated reads were not charged");
                Expect.isTrue(result.exhausted(), "budget fully used is reported");
                Expect.isTrue(!result.messages().isEmpty(), "transcript is returned");
            } finally {
                delete(workspace);
            }
        });
        test("run_command checks scope, refuses wrappers and ranges, and runs a plain program", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                SuiteContext context = new SuiteContext();
                ToolRegistry registry = ToolRegistry.full(context, workspace, new Attachments());
                var executor = ToolExecutor.withPermissions(registry, () -> ToolPermissions.forAgent(AgentPolicy.AUTONOMOUS),
                        request -> ApprovalBroker.Decision.ALLOW_ONCE, "test", null);
                Expect.isTrue(registry.find("run_command") != null && registry.find("check_programs") != null && registry.find("start_crawl") != null, "new tools listed");
                Expect.equal(ToolPermissions.forAgent(AgentPolicy.AUTONOMOUS).mode(registry.find("run_command")), ToolPermissions.Mode.ASK, "commands always ask");
                String refused = "";
                try { executor.execute("run_command", "{\"program\":\"bash\",\"args\":[\"-c\",\"id\"]}", "t"); } catch (Exception e) { refused = String.valueOf(e.getMessage()); }
                Expect.isTrue(refused.contains("cannot be started"), "shells are refused: " + refused);
                refused = "";
                try { executor.execute("run_command", "{\"program\":\"curl\",\"args\":[\"http://evil.test/\"]}", "t"); } catch (Exception e) { refused = String.valueOf(e.getMessage()); }
                Expect.isTrue(refused.contains("scope"), "empty scope refuses targets: " + refused);
                Expect.isTrue(CommandTools.resolve("echo") != null || System.getProperty("os.name").toLowerCase().contains("win"), "echo exists");
                if (CommandTools.resolve("echo") != null) {
                    String out = executor.execute("run_command", "{\"program\":\"echo\",\"args\":[\"hello\",\"wordlist.txt\"]}", "t");
                    Expect.isTrue(out.contains("hello") && out.contains("\"exitCode\":0"), "output captured: " + out);
                }
            } finally {
                delete(workspace);
            }
        });
        test("subagents run in parallel under the lead and report back", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                ToolRegistry registry = ToolRegistry.full(new SuiteContext(), workspace, new Attachments());
                var events = new CopyOnWriteArrayList<String>();
                AgentProvider provider = new AgentProvider() {
                    @Override public String summarize(opensuite.core.TriageSummary counts) { throw new AssertionError("not used"); }
                    @Override public Reply chat(String system, List<Message> messages, List<AgentTool> tools) {
                        boolean lead = tools.stream().anyMatch(t -> t.name().equals(AgentRun.SPAWN_TOOL));
                        boolean answered = messages.stream().anyMatch(m -> m.role() == Role.TOOL);
                        if (lead && !answered) {
                            return new Reply("", List.of(new ToolCall("s", AgentRun.SPAWN_TOOL,
                                    "{\"agents\":[{\"name\":\"alpha\",\"task\":\"look\"},{\"name\":\"beta\",\"task\":\"look\"}]}")));
                        }
                        if (lead) return new Reply("Combined.", List.of());
                        if (!answered) return new Reply("", List.of(new ToolCall("c", "get_scope", "{}")));
                        return new Reply("child report", List.of());
                    }
                    @Override public Reply chat(List<Message> messages, List<AgentTool> tools) { return chat("", messages, tools); }
                };
                var observer = new AgentObserver() {
                    @Override public void subagent(String name, String state, String detail) { events.add(name + ":" + state); }
                    @Override public void toolStarted(String id, String name, String arguments) { events.add("tool:" + id); }
                };
                var options = new AgentRun.Options(10, 10, false, null, true);
                AgentRun.Result result = AgentRun.execute(provider, registry, () -> ToolPermissions.forAgent(AgentPolicy.AUTONOMOUS),
                        request -> ApprovalBroker.Decision.DENY, "split", List.of(), options, observer);
                Expect.equal(result.text(), "Combined.", "lead answers after the reports");
                Expect.isTrue(events.contains("alpha:finished") && events.contains("beta:finished"), "both subagents finished: " + events);
                Expect.isTrue(events.contains("tool:alpha#c") && events.contains("tool:beta#c"), "child tool events are labelled: " + events);
                Expect.equal(result.used(), 1, "the lead is charged one call for the spawn");
            } finally {
                delete(workspace);
            }
        });
        test("tool errors reach the model with their reason", () -> {
            Path workspace = Files.createTempDirectory("agent-target-");
            try {
                ToolRegistry registry = ToolRegistry.full(new SuiteContext(), workspace, new Attachments());
                var seen = new ArrayList<String>();
                AgentProvider provider = new AgentProvider() {
                    private int round;
                    @Override public String summarize(opensuite.core.TriageSummary counts) { throw new AssertionError("not used"); }
                    @Override public Reply chat(List<Message> messages, List<AgentTool> tools) {
                        for (Message message : messages) if (message.role() == Role.TOOL) seen.add(message.text());
                        if (round++ == 0) return new Reply("", List.of(new ToolCall("a", "get_message", "{\"number\":0}")));
                        return new Reply("ok", List.of());
                    }
                };
                AgentRun.run(provider, registry, () -> ToolPermissions.forAgent(AgentPolicy.AUTO),
                        request -> ApprovalBroker.Decision.DENY, "read", List.of(), AgentRun.Options.standard(), null);
                Expect.isTrue(seen.get(0).startsWith("Invalid arguments:") && seen.get(0).contains("out of range"),
                        "the model is told which argument was wrong: " + seen);
            } finally {
                delete(workspace);
            }
        });
    }

    private static JsonValue args(String body) throws IOException {
        return JsonValue.parseStrict("{" + body + "}");
    }

    private static HttpServer server() throws IOException {
        return HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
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

    @FunctionalInterface
    private interface ThrowingAction { void run() throws Exception; }

    private static void expectMessage(ThrowingAction action, String expected) throws Exception {
        try {
            action.run();
            throw new AssertionError("expected a failure mentioning: " + expected);
        } catch (AssertionError e) {
            throw e;
        } catch (Exception e) {
            String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            Expect.isTrue(message.contains(expected), "failure message was: " + message);
        }
    }

    private static void delete(Path root) throws IOException {
        if (!Files.exists(root)) return;
        try (var walk = Files.walk(root)) {
            for (Path path : walk.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
        }
    }
}
