package opensuite.agent;

import com.sun.net.httpserver.HttpServer;
import opensuite.core.TriageSummary;
import opensuite.spider.Cdp.JsonValue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public final class AgentProviderTest {
    private static final TriageSummary COUNTS = new TriageSummary(2, 1, 0, 0);

    public void run() {
        Harness.suite("AI triage providers");
        for (String schema : new String[]{"openai", "anthropic"}) {
            test(schema + " sends only counts and does not accept a tool reply", () -> {
                boolean openai = schema.equals("openai");
                String originPath = openai ? "/v1/chat/completions" : "/v1/messages";
                String text = openai ? "{\"choices\":[{\"message\":{\"content\":\"Review high first.\"}}]}"
                        : "{\"content\":[{\"type\":\"text\",\"text\":\"Review high first.\"}]}";
                String mixed = openai ? "{\"choices\":[{\"message\":{\"content\":\"Text\",\"tool_calls\":[{}]}}]}"
                        : "{\"content\":[{\"type\":\"text\",\"text\":\"Text\"},{\"type\":\"tool_use\"}]}";
                AtomicReference<String> reply = new AtomicReference<>(text);
                AtomicReference<JsonValue> received = new AtomicReference<>();
                AtomicReference<String> auth = new AtomicReference<>();
                HttpServer server = server();
                server.createContext(originPath, exchange -> {
                    try (exchange) {
                        received.set(JsonValue.parseStrict(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                        auth.set(exchange.getRequestHeaders().getFirst(openai ? "Authorization" : "x-api-key"));
                        byte[] response = reply.get().getBytes(StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(200, 0);
                        exchange.getResponseBody().write(response);
                    }
                });
                server.start();
                try {
                    AgentConfig config = config(server, schema);
                    config.apiKey = "fixture-key";
                    AgentProvider provider = AgentProvider.create(config);
                    Expect.isTrue(provider.summarize(COUNTS).equals("Review high first."), "plain model text");
                    JsonValue body = received.get();
                    var messages = body.get("messages").asArray();
                    int userIndex = openai ? 1 : 0;
                    Expect.isTrue(messages.size() == userIndex + 1 && body.get("tools") == null, "no tool definitions or transcript");
                    Expect.isTrue(messages.get(userIndex).get("content").asString().equals(COUNTS.json()), "exact counts payload");
                    Expect.isTrue(auth.get().equals(openai ? "Bearer fixture-key" : "fixture-key"), "credential uses provider header");
                    reply.set(mixed);
                    expectFailure(() -> provider.summarize(COUNTS), "tool call");
                    reply.set("x".repeat(300_000));
                    expectFailure(() -> provider.summarize(COUNTS), "256 KiB");
                } finally {
                    server.stop(0);
                }
            });
        }
        test("interrupting triage stops waiting for a stalled model", () -> {
            HttpServer server = server();
            CountDownLatch started = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            server.createContext("/v1/chat/completions", exchange -> {
                try (exchange) {
                    exchange.getRequestBody().readAllBytes();
                    exchange.sendResponseHeaders(200, 0);
                    started.countDown();
                    release.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            server.start();
            AtomicReference<String> failure = new AtomicReference<>();
            Thread worker = Thread.ofVirtual().start(() -> {
                try {
                    AgentProvider.create(config(server, "openai")).summarize(COUNTS);
                } catch (IOException e) {
                    failure.set(e.getMessage());
                }
            });
            try {
                Expect.isTrue(started.await(5, TimeUnit.SECONDS), "request is waiting for the response body");
                worker.interrupt();
                worker.join(5000);
                Expect.isTrue(!worker.isAlive() && "The model request was interrupted.".equals(failure.get()), "interruption stops the wait");
            } finally {
                release.countDown();
                server.stop(0);
                worker.interrupt();
            }
        });
        test("endpoint preferences omit keys and reject URLs with credentials", () -> {
            Path directory = Files.createTempDirectory("triage-prefs-");
            Path file = directory.resolve("agent.properties");
            try {
                AgentConfig config = new AgentConfig();
                config.baseUrl = "https://model.test/v1";
                config.model = "example";
                config.apiKey = "fixture-key";
                config.save(file);
                Expect.isTrue(!Files.readString(file).contains("fixture-key"), "key is not persisted");
                config.baseUrl = "https://user:fixture-key@model.test";
                expectFailure(() -> config.save(file), "without credentials");
                AgentConfig loaded = AgentConfig.load(file);
                Expect.isTrue(loaded.baseUrl.equals("https://model.test/v1") && loaded.model.equals("example")
                        && loaded.apiKey.isEmpty(), "valid settings preserved without credential");
            } finally {
                Files.deleteIfExists(file);
                Files.deleteIfExists(directory);
            }
        });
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

    private static void expectFailure(IoAction action, String expected) throws IOException {
        try {
            action.run();
            throw new AssertionError("Expected failure containing: " + expected);
        } catch (IOException e) {
            Expect.isTrue(e.getMessage().contains(expected), e.getMessage());
        }
    }

    @FunctionalInterface
    private interface IoAction { void run() throws IOException; }
}
