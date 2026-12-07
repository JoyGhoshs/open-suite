package opensuite.core;

import opensuite.spider.Cdp.JsonValue;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.function.Supplier;

public final class TriageMcp {
    private static final String VERSION = "2025-11-25";
    private static final Set<String> VERSIONS = Set.of("2024-11-05", "2025-03-26", "2025-06-18", VERSION);
    private static final int MAX_LINE_BYTES = 64 * 1024;
    private static final int MAX_SUMMARY_BYTES = 1024;
    private static final String TOOL = "get_triage_summary";
    private static final String TOOLS = "{\"tools\":[{\"name\":\"" + TOOL + "\","
            + "\"description\":\"Read finding counts by severity from the exported Open Suite snapshot.\","
            + "\"inputSchema\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false},"
            + "\"annotations\":{\"readOnlyHint\":true,\"openWorldHint\":false}}]}";

    private final ToolSet tools;
    private enum State { NEW, INITIALIZING, READY }
    private volatile State state = State.NEW;

    private TriageMcp(ToolSet tools) { this.tools = tools; }

    static TriageMcp session(ToolSet tools) { return new TriageMcp(tools); }

    static ToolSet summaryTools(Supplier<TriageSummary> summary) {
        return new ToolSet() {
            @Override public String listJson() { return TOOLS; }

            @Override public String call(String name, JsonValue arguments) throws UnknownTool {
                if (!TOOL.equals(name)) throw new UnknownTool();
                if (arguments != null && !arguments.keys().isEmpty()) {
                    throw new IllegalArgumentException("The tool takes no arguments");
                }
                return summary.get().json();
            }
        };
    }

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("Usage: opensuite.ui.Main --triage-mcp <triage-summary.json>");
            System.exit(2);
        }
        try {
            TriageSummary summary;
            try (InputStream file = Files.newInputStream(Path.of(args[0]))) {
                byte[] bytes = file.readNBytes(MAX_SUMMARY_BYTES + 1);
                if (bytes.length > MAX_SUMMARY_BYTES) throw new IllegalArgumentException();
                summary = TriageSummary.parse(utf8(bytes));
            }
            serve(System.in, System.out, summary);
            if (System.out.checkError()) throw new IOException();
        } catch (IOException | IllegalArgumentException e) {
            System.err.println("Could not read the triage summary or complete the MCP session.");
            System.exit(1);
        } catch (RuntimeException e) {
            System.err.println("Invalid triage summary.");
            System.exit(1);
        }
    }

    static void serve(InputStream input, OutputStream output, TriageSummary summary) throws IOException {
        var server = session(summaryTools(() -> summary));
        var in = new BufferedInputStream(input);
        var line = new ByteArrayOutputStream();
        for (int b; (b = in.read()) != -1;) {
            if (b == '\n') {
                String answer;
                try { answer = server.handle(utf8(line.toByteArray())); }
                catch (CharacterCodingException e) { answer = error("null", -32700, "Parse error"); }
                if (answer != null) {
                    output.write((answer + "\n").getBytes(StandardCharsets.UTF_8));
                    output.flush();
                }
                line.reset();
            } else {
                if (line.size() == MAX_LINE_BYTES) throw new IOException("MCP message too large");
                line.write(b);
            }
        }
        if (line.size() != 0) throw new IOException("Incomplete MCP message");
    }

    String handleRequest(JsonValue request) { return handle(request.raw()); }

    private String handle(String line) {
        JsonValue request;
        try { request = JsonValue.parseStrict(line); }
        catch (RuntimeException e) { return error("null", -32700, "Parse error"); }
        JsonValue idValue = request.get("id");
        if (idValue != null && !idValue.isString() && !idValue.isNumber()) {
            return error("null", -32600, "Invalid request ID");
        }
        String id = idValue == null ? "null" : idValue.raw();
        String method = string(request.get("method"));
        if (!"2.0".equals(string(request.get("jsonrpc"))) || method == null) {
            return error(id, -32600, "Invalid request");
        }
        JsonValue params = request.get("params");
        if (params != null && !params.isObject()) return idValue == null ? null : error(id, -32602, "Invalid params");
        if (idValue == null) {
            if ("notifications/initialized".equals(method) && state == State.INITIALIZING) state = State.READY;
            return null;
        }
        if ("ping".equals(method)) return result(id, "{}");
        if ("initialize".equals(method)) {
            if (state != State.NEW) return error(id, -32600, "Already initialized");
            String requested = params == null ? null : string(params.get("protocolVersion"));
            if (requested == null || requested.isBlank()) return error(id, -32602, "Missing protocolVersion");
            JsonValue client = params.get("clientInfo");
            JsonValue capabilities = params.get("capabilities");
            if (client == null || !client.isObject() || string(client.get("name")) == null
                    || string(client.get("version")) == null || capabilities == null || !capabilities.isObject()) {
                return error(id, -32602, "Invalid clientInfo or capabilities");
            }
            String version = VERSIONS.contains(requested) ? requested : VERSION;
            state = State.INITIALIZING;
            return result(id, "{\"protocolVersion\":\"" + version + "\",\"capabilities\":{\"tools\":{\"listChanged\":false}},"
                    + "\"serverInfo\":{\"name\":\"open-suite\",\"title\":\"Open Suite\",\"version\":\"1.1.0\"},"
                    + "\"instructions\":" + RestApi.str(tools.instructions()) + "}");
        }
        if (state != State.READY) return error(id, -32002, "Server not initialized");
        if ("tools/list".equals(method)) return result(id, tools.listJson());
        if ("tools/call".equals(method)) {
            String name = params == null ? null : string(params.get("name"));
            if (name == null) return error(id, -32602, "Missing tool name");
            JsonValue arguments = params.get("arguments");
            if (arguments != null && !arguments.isObject()) return error(id, -32602, "Expected an arguments object");
            try {
                return toolResult(id, tools.call(name, arguments), false);
            } catch (ToolSet.UnknownTool e) {
                return error(id, -32602, "Unknown tool");
            } catch (IllegalArgumentException e) {
                return toolResult(id, "Invalid arguments: " + message(e), true);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return toolResult(id, "Tool call interrupted.", true);
            } catch (IllegalStateException e) {
                return toolResult(id, "Tool call was not approved.", true);
            } catch (IOException e) {
                return toolResult(id, "Tool call failed: " + message(e), true);
            } catch (Exception e) {
                return toolResult(id, "Tool call failed.", true);
            }
        }
        return error(id, -32601, "Method not found");
    }

    private static String message(Exception e) {
        String text = e.getMessage();
        if (text == null || text.isBlank()) return "no detail";
        text = text.replaceAll("\s+", " ").strip();
        return text.length() <= 300 ? text : text.substring(0, 300) + "...";
    }

    private static String toolResult(String id, String text, boolean failed) {
        return result(id, "{\"content\":[{\"type\":\"text\",\"text\":" + RestApi.str(text) + "}]"
                + (failed ? ",\"isError\":true" : "") + "}");
    }

    private static String utf8(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
    }

    private static String string(JsonValue value) { return value != null && value.isString() ? value.asString() : null; }
    private static String result(String id, String json) { return response(id) + ",\"result\":" + json + "}"; }
    private static String error(String id, int code, String message) {
        return response(id) + ",\"error\":{\"code\":" + code + ",\"message\":" + RestApi.str(message) + "}}";
    }
    private static String response(String id) { return "{\"jsonrpc\":\"2.0\",\"id\":" + id; }
}
