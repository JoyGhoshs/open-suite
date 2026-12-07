package opensuite.core;

import opensuite.spider.Cdp.JsonValue;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;

public final class TriageMcpHttpServerTest {
    public void run() {
        Harness.suite("triage MCP HTTP");
        Harness.test("authenticated loopback Streamable HTTP serves live counts and rejects unsafe requests", () -> {
            AtomicReference<TriageSummary> current = new AtomicReference<>(new TriageSummary(1, 2, 3, 4));
            try (var server = new TriageMcpHttpServer(current::get)) {
                server.start();
                URI endpoint = URI.create(server.endpoint());
                HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
                String initial = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{" +
                        "\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}";
                var noAuth = send(client, endpoint, null, null, null, initial, null);
                Expect.isTrue(noAuth.statusCode() == 401, "unauthenticated client rejected");
                var badOrigin = send(client, endpoint, server.token(), null, null, initial, "https://attacker.invalid");
                Expect.isTrue(badOrigin.statusCode() == 403, "remote origin rejected");
                var init = send(client, endpoint, server.token(), null, null, initial, null);
                Expect.isTrue(init.statusCode() == 200, "initialize succeeds");
                String session = init.headers().firstValue("MCP-Session-Id").orElseThrow();
                JsonValue initialized = JsonValue.parseStrict(init.body());
                String version = initialized.get("result").get("protocolVersion").asString();
                Expect.isTrue(version.equals("2025-11-25"), "protocol version negotiated");
                var notification = send(client, endpoint, server.token(), session, version,
                        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", null);
                Expect.isTrue(notification.statusCode() == 202, "initialized notification gets accepted without body");
                var tools = send(client, endpoint, server.token(), session, version,
                        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}", null);
                Expect.isTrue(JsonValue.parseStrict(tools.body()).get("result").get("tools").asArray().size() == 1, "one tool is exposed");
                current.set(new TriageSummary(9, 0, 0, 1));
                var call = send(client, endpoint, server.token(), session, version,
                        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"get_triage_summary\"}}", null);
                String snapshot = JsonValue.parseStrict(call.body()).get("result").get("content").at(0).get("text").asString();
                Expect.isTrue(TriageSummary.parse(snapshot).equals(current.get()), "tool reads current project snapshot");
                var wrongVersion = send(client, endpoint, server.token(), session, "2025-06-18",
                        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}", null);
                Expect.isTrue(wrongVersion.statusCode() == 400, "wrong negotiated version rejected");
                var get = client.send(HttpRequest.newBuilder(endpoint).header("Authorization", "Bearer " + server.token())
                        .GET().build(), HttpResponse.BodyHandlers.discarding());
                Expect.isTrue(get.statusCode() == 405, "GET explicitly unsupported");
                var delete = client.send(HttpRequest.newBuilder(endpoint).header("Authorization", "Bearer " + server.token())
                        .header("MCP-Session-Id", session).header("MCP-Protocol-Version", version)
                        .DELETE().build(), HttpResponse.BodyHandlers.discarding());
                Expect.isTrue(delete.statusCode() == 204, "client can close session");
                var gone = send(client, endpoint, server.token(), session, version,
                        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\"}", null);
                Expect.isTrue(gone.statusCode() == 404, "closed session cannot be reused");
            } catch (Exception e) { throw new AssertionError(e); }
        });
    }

    private static HttpResponse<String> send(HttpClient client, URI endpoint, String token, String session,
                                              String version, String body, String origin) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(5))
                .header("Accept", "application/json, text/event-stream")
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        if (token != null) request.header("Authorization", "Bearer " + token);
        if (session != null) request.header("MCP-Session-Id", session);
        if (version != null) request.header("MCP-Protocol-Version", version);
        if (origin != null) request.header("Origin", origin);
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
