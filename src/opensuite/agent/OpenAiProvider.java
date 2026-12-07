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

final class OpenAiProvider implements AgentProvider {
    private final AgentConfig config;

    OpenAiProvider(AgentConfig config) {
        this.config = config;
    }

    @Override public String summarize(TriageSummary counts) throws IOException {
        String body = "{\"model\":" + AgentHttp.quote(config.model) + ",\"messages\":["
                + "{\"role\":\"system\",\"content\":" + AgentHttp.quote(AgentHttp.INSTRUCTION) + "},"
                + "{\"role\":\"user\",\"content\":" + AgentHttp.quote(counts.json()) + "}]}";
        var headers = config.apiKey.isBlank() ? Map.<String, String>of() : Map.of("Authorization", "Bearer " + config.apiKey);
        JsonValue root = AgentHttp.parse(AgentHttp.post(config, "/v1/chat/completions", body, headers));
        JsonValue choices = root.get("choices");
        JsonValue choice = choices == null ? null : choices.at(0);
        JsonValue message = choice == null ? null : choice.get("message");
        if (message != null) {
            JsonValue toolCalls = message.get("tool_calls");
            JsonValue functionCall = message.get("function_call");
            JsonValue reason = choice.get("finish_reason");
            if (toolCalls != null && !toolCalls.isNull() && (!toolCalls.isArray() || !toolCalls.asArray().isEmpty())
                    || functionCall != null && !functionCall.isNull()
                    || reason != null && ("tool_calls".equals(reason.asString()) || "function_call".equals(reason.asString()))) {
                throw new IOException("The model requested a tool call; only text summaries are supported.");
            }
            JsonValue content = message.get("content");
            if (content != null && content.isString()) return AgentHttp.requireText(content.asString());
        }
        return AgentHttp.requireText("");
    }

    @Override public Reply chat(List<Message> messages, List<AgentTool> tools) throws IOException {
        return chat(AgentPrompt.base(), messages, tools);
    }

    @Override public Reply chat(String system, List<Message> messages, List<AgentTool> tools) throws IOException {
        var conversation = new StringJoiner(",", "[", "]");
        conversation.add("{\"role\":\"system\",\"content\":" + quote(system) + "}");
        for (Message message : messages) {
            var calls = new StringJoiner(",", "[", "]");
            for (ToolCall call : message.calls()) {
                calls.add("{\"id\":" + quote(call.id()) + ",\"type\":\"function\",\"function\":{\"name\":"
                        + quote(call.name()) + ",\"arguments\":" + quote(call.argumentsJson()) + "}}");
            }
            conversation.add("{\"role\":" + quote(message.role().name().toLowerCase(java.util.Locale.ROOT))
                    + ",\"content\":" + quote(message.text())
                    + (message.role() == Role.TOOL ? ",\"tool_call_id\":" + quote(message.callId()) : "")
                    + (message.calls().isEmpty() ? "" : ",\"tool_calls\":" + calls) + "}");
        }
        var definitions = new StringJoiner(",", "[", "]");
        for (AgentTool tool : tools) {
            definitions.add("{\"type\":\"function\",\"function\":{\"name\":" + quote(tool.name())
                    + ",\"description\":" + quote(tool.description()) + ",\"parameters\":" + tool.schema() + "}}");
        }
        String body = "{\"model\":" + quote(config.model) + ",\"messages\":" + conversation
                + (tools.isEmpty() ? "" : ",\"tools\":" + definitions) + "}";
        var headers = config.apiKey.isBlank() ? Map.<String, String>of() : Map.of("Authorization", "Bearer " + config.apiKey);
        JsonValue root = AgentHttp.parse(AgentHttp.post(config, "/v1/chat/completions", body, headers));
        JsonValue choices = root.get("choices");
        JsonValue choice = choices == null ? null : choices.at(0);
        JsonValue message = choice == null ? null : choice.get("message");
        if (message == null || !message.isObject()) throw new IOException("Missing assistant message.");
        JsonValue legacy = message.get("function_call");
        if (legacy != null && !legacy.isNull() || "function_call".equals(string(choice.get("finish_reason")))) {
            throw new IOException("The endpoint returned a legacy function call.");
        }
        var calls = new ArrayList<ToolCall>();
        JsonValue values = message.get("tool_calls");
        if (values != null && !values.isNull()) {
            if (!values.isArray() || values.asArray().size() > AgentHttp.MAX_CALLS) throw new IOException("Invalid tool calls.");
            for (JsonValue value : values.asArray()) {
                JsonValue fn = value.get("function");
                String id = string(value.get("id"));
                String name = fn == null ? "" : string(fn.get("name"));
                String args = fn == null ? "" : string(fn.get("arguments"));
                if (!"function".equals(string(value.get("type"))) || id.isBlank() || name.isBlank()) {
                    throw new IOException("Malformed tool call.");
                }
                calls.add(new ToolCall(id, name, args.isBlank() ? "{}" : args));
            }
        }
        String text = string(message.get("content"));
        if (calls.isEmpty() && text.isBlank()) {
            StringBuilder detail = new StringBuilder();
            String reason = string(choice.get("finish_reason"));
            if (!reason.isBlank()) detail.append("finish reason ").append(reason);
            StringBuilder fields = new StringBuilder();
            for (String key : message.keys()) {
                JsonValue value = message.get(key);
                if (value == null || value.isNull() || value.isString() && value.asString().isBlank()) continue;
                if (fields.length() > 0) fields.append(", ");
                fields.append(key);
            }
            if (fields.length() > 0) detail.append(detail.length() > 0 ? "; " : "").append("reply fields: ").append(fields);
            throw new EmptyReply(detail.toString());
        }
        return new Reply(text, calls);
    }
}
