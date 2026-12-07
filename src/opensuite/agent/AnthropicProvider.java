package opensuite.agent;

import opensuite.core.TriageSummary;
import opensuite.spider.Cdp.JsonValue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;

import static opensuite.agent.AgentHttp.quote;
import static opensuite.agent.AgentHttp.string;

final class AnthropicProvider implements AgentProvider {
    private final AgentConfig config;

    AnthropicProvider(AgentConfig config) {
        this.config = config;
    }

    @Override public String summarize(TriageSummary counts) throws IOException {
        String body = "{\"model\":" + AgentHttp.quote(config.model) + ",\"max_tokens\":4096,\"system\":"
                + AgentHttp.quote(AgentHttp.INSTRUCTION) + ",\"messages\":[{\"role\":\"user\",\"content\":"
                + AgentHttp.quote(counts.json()) + "}]}";
        var headers = Map.of("x-api-key", config.apiKey, "anthropic-version", "2023-06-01");
        JsonValue root = AgentHttp.parse(AgentHttp.post(config, "/v1/messages", body, headers));
        StringBuilder text = new StringBuilder();
        JsonValue reason = root.get("stop_reason");
        if (reason != null && "tool_use".equals(reason.asString())) throw toolCall();
        JsonValue blocks = root.get("content");
        if (blocks != null && blocks.isArray()) {
            for (JsonValue block : blocks.asArray()) {
                JsonValue type = block.get("type");
                if (type == null) continue;
                if ("tool_use".equals(type.asString()) || "server_tool_use".equals(type.asString())) throw toolCall();
                JsonValue value = block.get("text");
                if ("text".equals(type.asString()) && value != null && value.isString()) text.append(value.asString());
            }
        }
        return AgentHttp.requireText(text.toString());
    }

    @Override public Reply chat(List<Message> messages, List<AgentTool> tools) throws IOException {
        return chat(AgentPrompt.base(), messages, tools);
    }

    @Override public Reply chat(String system, List<Message> messages, List<AgentTool> tools) throws IOException {
        var conversation = new StringJoiner(",", "[", "]");
        for (int i = 0; i < messages.size(); i++) {
            Message message = messages.get(i);
            var blocks = new StringJoiner(",", "[", "]");
            if (message.role() == Role.TOOL) {
                while (true) {
                    blocks.add("{\"type\":\"tool_result\",\"tool_use_id\":" + quote(message.callId())
                            + ",\"content\":" + quote(message.text()) + "}");
                    if (i + 1 == messages.size() || messages.get(i + 1).role() != Role.TOOL) break;
                    message = messages.get(++i);
                }
            } else {
                if (!message.text().isBlank()) blocks.add("{\"type\":\"text\",\"text\":" + quote(message.text()) + "}");
                for (ToolCall call : message.calls()) {
                    blocks.add("{\"type\":\"tool_use\",\"id\":" + quote(call.id()) + ",\"name\":" + quote(call.name())
                            + ",\"input\":" + call.argumentsJson() + "}");
                }
            }
            conversation.add("{\"role\":\"" + (message.role() == Role.ASSISTANT ? "assistant" : "user")
                    + "\",\"content\":" + blocks + "}");
        }
        var definitions = new StringJoiner(",", "[", "]");
        for (AgentTool tool : tools) {
            definitions.add("{\"name\":" + quote(tool.name()) + ",\"description\":" + quote(tool.description())
                    + ",\"input_schema\":" + tool.schema() + "}");
        }
        String body = "{\"model\":" + quote(config.model) + ",\"max_tokens\":8192,\"system\":"
                + quote(system) + ",\"messages\":" + conversation
                + (tools.isEmpty() ? "" : ",\"tools\":" + definitions) + "}";
        var headers = Map.of("x-api-key", config.apiKey, "anthropic-version", "2023-06-01");
        JsonValue root = AgentHttp.parse(AgentHttp.post(config, "/v1/messages", body, headers));
        JsonValue blocks = root.get("content");
        if (blocks == null || !blocks.isArray()) throw new IOException("Missing assistant content.");
        var calls = new ArrayList<ToolCall>();
        var text = new StringBuilder();
        for (JsonValue block : blocks.asArray()) {
            switch (string(block.get("type"))) {
                case "text" -> text.append(string(block.get("text")));
                case "thinking", "redacted_thinking" -> { }
                case "tool_use" -> {
                    String id = string(block.get("id"));
                    String name = string(block.get("name"));
                    JsonValue args = block.get("input");
                    if (args == null || args.isNull()) args = JsonValue.parseStrict("{}");
                    if (id.isBlank() || name.isBlank() || !args.isObject() || calls.size() == AgentHttp.MAX_CALLS) {
                        throw new IOException("Invalid tool call.");
                    }
                    calls.add(new ToolCall(id, name, args.raw()));
                }
                default -> throw new IOException("Unsupported assistant content block.");
            }
        }
        if (calls.isEmpty() && text.toString().isBlank()) {
            String reason = string(root.get("stop_reason"));
            throw new EmptyReply(reason.isBlank() ? "" : "stop reason " + reason);
        }
        return new Reply(text.toString(), calls);
    }

    private static IOException toolCall() {
        return new IOException("The model requested a tool call; only text summaries are supported.");
    }
}
