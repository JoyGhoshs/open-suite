package opensuite.agent;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class ToolPermissions {

    public enum Mode {
        OFF("Off"), ASK("Ask"), AUTO("Allow");

        private final String label;
        Mode(String label) { this.label = label; }
        @Override public String toString() { return label; }

        public static Mode of(String name) {
            for (Mode mode : values()) if (mode.name().equalsIgnoreCase(name)) return mode;
            return null;
        }
    }

    public static final String SUMMARY_TOOL = "get_triage_summary";

    private final Map<String, Mode> overrides = new ConcurrentHashMap<>();
    private final boolean externalClient;
    private volatile AgentPolicy base;

    private ToolPermissions(AgentPolicy base, boolean externalClient) {
        this.base = base == null ? AgentPolicy.AUTO : base;
        this.externalClient = externalClient;
    }

    public static ToolPermissions forAgent(AgentPolicy base) { return new ToolPermissions(base, false); }

    public static ToolPermissions forMcp(AgentPolicy base) { return new ToolPermissions(base, true); }

    public AgentPolicy base() { return base; }

    public void setBase(AgentPolicy policy) { this.base = policy == null ? AgentPolicy.AUTO : policy; }

    public Mode mode(AgentTool tool) {
        Mode chosen = overrides.get(tool.name());
        if (chosen != null) return chosen;
        return defaultMode(tool);
    }

    public Mode defaultMode(AgentTool tool) {
        Mode mode = base.defaultMode(tool);
        if (externalClient && mode == Mode.AUTO && base != AgentPolicy.AUTONOMOUS
                && !SUMMARY_TOOL.equals(tool.name())) {
            return Mode.ASK;
        }
        return mode;
    }

    public boolean overridden(AgentTool tool) { return overrides.containsKey(tool.name()); }

    public void set(String tool, Mode mode) {
        if (mode == null) overrides.remove(tool);
        else overrides.put(tool, mode);
    }

    public void clear() { overrides.clear(); }

    public Map<String, Mode> overrides() { return new LinkedHashMap<>(overrides); }
}
