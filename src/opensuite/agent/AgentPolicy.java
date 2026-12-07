package opensuite.agent;

public enum AgentPolicy {
    AUTO("Auto", "Runs read tools on its own; asks before anything that writes, changes the project or contacts a target."),
    HITL("HITL", "Asks before every tool call."),
    AUTONOMOUS("Autonomous", "Runs every enabled tool without asking. Requests still stay inside the project scope.");

    private final String label;
    private final String hint;

    AgentPolicy(String label, String hint) {
        this.label = label;
        this.hint = hint;
    }

    public String hint() { return hint; }

    public ToolPermissions.Mode defaultMode(AgentTool tool) {
        if (tool.effect() == AgentTool.Effect.EXEC) return ToolPermissions.Mode.ASK;
        return switch (this) {
            case HITL -> ToolPermissions.Mode.ASK;
            case AUTONOMOUS -> ToolPermissions.Mode.AUTO;
            case AUTO -> tool.effect() == AgentTool.Effect.READ ? ToolPermissions.Mode.AUTO : ToolPermissions.Mode.ASK;
        };
    }

    public static AgentPolicy of(String name) {
        for (AgentPolicy policy : values()) if (policy.name().equalsIgnoreCase(name)) return policy;
        return AUTO;
    }

    @Override public String toString() { return label; }
}
