package opensuite.core;

import opensuite.spider.Cdp.JsonValue;

/**
 * The tools an MCP session may list and call. An implementation decides whether
 * a call needs operator approval before it runs.
 */
public interface ToolSet {

    /** The {@code tools/list} result: {@code {"tools":[...]}}. */
    String listJson();

    /** Run one tool and return the text that goes back to the caller. */
    String call(String name, JsonValue arguments) throws Exception;

    /** Guidance returned to the client when a session starts. */
    default String instructions() {
        return "Tools for reviewing findings and HTTP history in the open Open Suite project. "
                + "Tools that send traffic only work inside the project scope and need the operator's approval.";
    }

    /** Raised when the caller names a tool this set does not hold. */
    final class UnknownTool extends Exception {
        public UnknownTool() {
            super("Unknown tool", null, false, false);
        }
    }
}
