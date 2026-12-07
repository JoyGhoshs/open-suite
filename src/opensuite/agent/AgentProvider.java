package opensuite.agent;

import opensuite.core.TriageSummary;

import java.io.IOException;
import java.util.List;

public interface AgentProvider {
    String summarize(TriageSummary counts) throws IOException;

        Reply chat(List<Message> messages, List<AgentTool> tools) throws IOException;

    default Reply chat(String system, List<Message> messages, List<AgentTool> tools) throws IOException {
        return chat(messages, tools);
    }

    final class EmptyReply extends IOException {
        public EmptyReply(String detail) {
            super("The model returned no text and no tool call" + (detail.isBlank() ? "." : " (" + detail + ")."));
        }
    }

    record ToolCall(String id, String name, String argumentsJson) {}

    record Reply(String text, List<ToolCall> calls) {
        public Reply {
            text = text == null ? "" : text;
            calls = calls == null ? List.of() : List.copyOf(calls);
        }
    }

    enum Role { USER, ASSISTANT, TOOL }

    record Message(Role role, String text, List<ToolCall> calls, String callId, String toolName) {
        public Message {
            text = text == null ? "" : text;
            calls = calls == null ? List.of() : List.copyOf(calls);
        }

        public static Message user(String text) { return new Message(Role.USER, text, List.of(), null, null); }
        public static Message assistant(String text, List<ToolCall> calls) {
            return new Message(Role.ASSISTANT, text, calls, null, null);
        }
        public static Message tool(String callId, String toolName, String text) {
            return new Message(Role.TOOL, text, List.of(), callId, toolName);
        }
    }

    static AgentProvider create(AgentConfig config) {
        AgentConfig resolved = config.resolved();
        if ("anthropic".equalsIgnoreCase(resolved.schema)) return new AnthropicProvider(resolved);
        return new OpenAiProvider(resolved);
    }
}
