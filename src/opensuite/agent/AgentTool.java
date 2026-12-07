package opensuite.agent;

import opensuite.spider.Cdp.JsonValue;

public record AgentTool(String name, String title, String description, Effect effect,
                        String schema, Executor executor) {

    public enum Effect {
        READ("reads the loaded project", "Read", true, false, false),
        WRITE("writes a local file", "Local file", false, false, false),
        MODIFY("changes the project", "Project change", false, true, false),
        ACTIVE("sends traffic to a target or starts a scan", "Active testing", false, true, true),
        EXEC("runs an external program on this machine", "Command", false, true, true);

        private final String label;
        private final String group;
        private final boolean readOnly;
        private final boolean destructive;
        private final boolean openWorld;

        Effect(String label, String group, boolean readOnly, boolean destructive, boolean openWorld) {
            this.label = label;
            this.group = group;
            this.readOnly = readOnly;
            this.destructive = destructive;
            this.openWorld = openWorld;
        }

        public String label() { return label; }
        public String group() { return group; }
        public boolean readOnly() { return readOnly; }
        public boolean destructive() { return destructive; }
        public boolean openWorld() { return openWorld; }
    }

    @FunctionalInterface
    public interface Executor {
        String run(JsonValue arguments) throws Exception;
    }

    public String mcpJson() {
        return "{\"name\":" + AgentHttp.quote(name)
                + ",\"title\":" + AgentHttp.quote(title)
                + ",\"description\":" + AgentHttp.quote(description)
                + ",\"inputSchema\":" + schema
                + ",\"annotations\":{\"title\":" + AgentHttp.quote(title)
                + ",\"readOnlyHint\":" + effect.readOnly()
                + ",\"destructiveHint\":" + (!effect.readOnly() && effect.destructive())
                + ",\"idempotentHint\":" + effect.readOnly()
                + ",\"openWorldHint\":" + effect.openWorld() + "}}";
    }
}
